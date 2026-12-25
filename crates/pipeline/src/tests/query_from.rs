use super::extended_errors::codes;
use super::*;
use crate::tests::expired::{Stop, stopped_as};

/// A zone with data at `nas`, nothing of type TXT there, no name `none`, and a cut at
/// `sub`.
const HOME: &str = "$TTL 300\n\
     @      IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
     @      IN NS  ns.home.test.\n\
     ns     IN A   192.168.1.1\n\
     nas    IN A   192.168.1.10\n\
     sub    IN NS  ns.sub.home.test.\n\
     ns.sub IN A   192.168.1.20\n";

/// The client inside the list, and one outside it. Recursion is open to both.
const INSIDE: &str = "192.168.1.50";
const OUTSIDE: &str = "198.51.100.7";

fn ranges(texts: &[&str]) -> Vec<dns_proto::IpNet> {
    texts
        .iter()
        .map(|text| dns_proto::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range")))
        .collect()
}

/// A service that holds `zones` and answers them to `192.168.1.0/24` alone. The recursion
/// list is the default, which holds `INSIDE` and not `OUTSIDE`, so `OUTSIDE` is a stranger.
fn narrowed(zones: Arc<zone::Zones>) -> DnsService {
    DnsService::new().built_with(Settings {
        zones,
        zone_query_from: ranges(&["192.168.1.0/24"]),
        recursion: tadoru_core::Recursion::default(),
        ..settings()
    })
}

/// `name` of type `qtype` asked by `client` over `transport`, with an OPT record and RD
/// set as `rd` says.
async fn asked(
    service: &DnsService,
    name: &[u8],
    qtype: RecordType,
    rd: bool,
    (client, transport): (&str, Transport),
) -> (Message<'static>, usize, usize) {
    let mut query = query_with_edns(name, qtype, 1232);
    if !rd {
        query[2] = 0x00;
    }
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = context(transport).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;
    let message = Message::parse(&out).expect("a response").into_owned();
    (message, out.len(), query.len())
}

/// A client outside the list gets REFUSED for every name of the zone: data, NODATA,
/// NXDOMAIN and a referral, with no records and AA clear. A client inside it gets each of
/// the four answers.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_for_all_of_the_zone() {
    let service = narrowed(zones_from(&[("home-test", "home.test.", HOME)]));
    let questions: [(&[u8], RecordType, bool); 4] = [
        (b"\x03nas\x04home\x04test\x00", RecordType::A, true),
        (b"\x03nas\x04home\x04test\x00", RecordType::TXT, true),
        (b"\x04none\x04home\x04test\x00", RecordType::A, true),
        (b"\x04host\x03sub\x04home\x04test\x00", RecordType::A, false),
    ];
    let mut inside = Vec::new();
    for (name, qtype, rd) in questions {
        let (refused, ..) = asked(&service, name, qtype, rd, (OUTSIDE, Transport::Udp)).await;
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{qtype:?}");
        assert!(refused.answers.is_empty() && refused.authorities.is_empty());
        assert!(!refused.flags.authoritative(), "AA on a refusal");
        let (answered, ..) = asked(&service, name, qtype, rd, (INSIDE, Transport::Udp)).await;
        inside.push((
            answered.rcode(),
            answered.answers.len(),
            answered.authorities.len(),
        ));
    }
    assert_eq!(
        inside,
        [
            (Rcode::NOERROR, 1, 0),
            (Rcode::NOERROR, 0, 1),
            (Rcode::NXDOMAIN, 0, 1),
            (Rcode::NOERROR, 0, 1),
        ],
        "data, NODATA, NXDOMAIN and the referral"
    );
}

/// A stranger outside the list and outside `allow_recursion` gets the same refusal for a
/// name of the zone as for a name outside every zone: over UDP no code, the same flags,
/// empty sections, and at most 271 octets, the header and the longest question; over a
/// connection code 18 on both. A refusal can be longer than its query, because it writes
/// the question in full where the query compressed it.
#[tokio::test]
async fn the_refusal_over_udp_looks_like_the_refusal_of_recursion() {
    let service = DnsService::new().built_with(Settings {
        zones: zones_from(&[("home-test", "home.test.", HOME)]),
        zone_query_from: ranges(&["192.168.1.0/24"]),
        recursion: tadoru_core::Recursion::default(),
        ..settings()
    });
    let zone_name: &[u8] = b"\x03nas\x04home\x04test\x00";
    let outside_name: &[u8] = b"\x07example\x03com\x00";
    let mut udp = Vec::new();
    for name in [zone_name, outside_name] {
        let (refused, out, query) = asked(
            &service,
            name,
            RecordType::A,
            true,
            (OUTSIDE, Transport::Udp),
        )
        .await;
        assert_eq!(refused.rcode(), Rcode::REFUSED);
        assert!(codes(&refused).is_empty(), "a UDP refusal carried a code");
        assert!(out <= 271, "a refusal of {out} octets answered {query}");
        assert!(
            refused.answers.is_empty()
                && refused.authorities.is_empty()
                && refused.additionals.is_empty(),
            "{refused:?}"
        );
        udp.push(refused.flags);
        let (over_tcp, ..) = asked(
            &service,
            name,
            RecordType::A,
            true,
            (OUTSIDE, Transport::Tcp),
        )
        .await;
        assert_eq!(over_tcp.rcode(), Rcode::REFUSED);
        assert_eq!(codes(&over_tcp), [18]);
    }
    assert_eq!(udp[0], udp[1], "the flags tell the two refusals apart");
}

/// The zones this build serves itself answer a client outside the list, and so does the
/// operator's zone for a client inside it.
#[tokio::test]
async fn a_built_in_zone_answers_everybody() {
    let service = narrowed(served_zones_from(&[("home-test", "home.test.", HOME)]));
    let (localhost, ..) = asked(
        &service,
        b"\x09localhost\x00",
        RecordType::A,
        true,
        (OUTSIDE, Transport::Udp),
    )
    .await;
    assert_eq!(localhost.rcode(), Rcode::NOERROR);
    assert_eq!(localhost.answers.len(), 1, "{localhost:?}");
    let (home, ..) = asked(
        &service,
        b"\x03nas\x04home\x04test\x00",
        RecordType::A,
        true,
        (OUTSIDE, Transport::Udp),
    )
    .await;
    assert_eq!(
        home.rcode(),
        Rcode::REFUSED,
        "the operator's zone beside it"
    );
}

/// The lookup of the flattening task is no client's, so a narrowed zone answers it.
#[tokio::test]
async fn the_server_itself_reads_a_narrowed_zone() {
    let service = narrowed(zones_from(&[("home-test", "home.test.", HOME)]));
    let target = Name::from_text("nas.home.test").expect("a name");
    match service.flatten_lookup(&target, RecordType::A).await {
        Lookup::Answered { rcode, answers, .. } => {
            assert_eq!((rcode, answers.len()), (Rcode::NOERROR, 1));
        }
        Lookup::Skipped => panic!("a local answer needs no place"),
    }
}

/// The code of a lookup of the flattening task.
fn rcode_of(lookup: Lookup) -> Rcode {
    match lookup {
        Lookup::Answered { rcode, .. } => rcode,
        Lookup::Skipped => panic!("the lookup found no place"),
    }
}

/// What a lookup for an ANAME owner gave: its code, or the rule that its chain broke.
fn verdict(lookup: Result<Lookup, Forbidden>) -> Result<Rcode, Forbidden> {
    lookup.map(rcode_of)
}

/// The lookup for an ANAME of a zone open to everybody fails where its chain reaches a
/// narrower zone: a target there, a local alias into it, and an outside alias into it,
/// which can change after the check of the set. The refusal names the narrower zone. The
/// same lookup for an owner in the narrow zone passes, and so does a lookup with no owner,
/// which no client reads.
#[tokio::test]
async fn a_lookup_into_a_narrower_zone_fails_for_a_wider_owner() {
    let alias = Record::new(
        Name::from_text("x.example.net").expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Cname(Name::from_text("nas.home.test").expect("a name")),
    );
    let (upstream, _) = answering_at(vec![alias]).await;
    let zones = zone::Zones::new(
        vec![
            listed(
                "open-test",
                "open.test.",
                OPEN,
                Some(&["0.0.0.0/0", "::/0"]),
            ),
            listed("home-test", "home.test.", HOME, Some(&["192.168.1.0/24"])),
        ],
        zone::Served::Upstream,
    )
    .expect("the zones this test wrote");
    let service = DnsService::new().built_with(Settings {
        zones: Arc::new(zones),
        zone_query_from: ranges(&["0.0.0.0/0", "::/0"]),
        recursion: tadoru_core::Recursion::default(),
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        // With the rebinding check off, so the outside alias into this network reads, and
        // only the rule of the narrower zone fails its lookup.
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..settings()
    });
    let open = zone::ZoneId::new("open-test").expect("an id");
    let home = zone::ZoneId::new("home-test").expect("an id");
    for target in ["nas.home.test", "www.open.test", "x.example.net"] {
        let target = Name::from_text(target).expect("a name");
        let owned = service.flatten_lookup_of(&open, &target, RecordType::A);
        assert!(
            matches!(
                verdict(owned.await),
                Err(Forbidden::Narrower { ref zone, .. }) if *zone == home
            ),
            "{target}"
        );
        let ownerless = service.flatten_lookup(&target, RecordType::A);
        assert_eq!(rcode_of(ownerless.await), Rcode::NOERROR, "{target}");
    }
    let nas = Name::from_text("nas.home.test").expect("a name");
    let inside = service.flatten_lookup_of(&home, &nas, RecordType::A);
    assert_eq!(verdict(inside.await), Ok(Rcode::NOERROR));
    // An owner zone that the revision does not hold reads nothing.
    let gone = zone::ZoneId::new("gone-test").expect("an id");
    let looked = service.flatten_lookup_of(&gone, &nas, RecordType::A);
    assert_eq!(verdict(looked.await), Err(Forbidden::NoZone { zone: gone }));
}

/// A target in a stopped zone answers SERVFAIL, as the query path answers every name of
/// such a zone, and no rule refuses it: nothing of the narrower zone was read. A copy past its
/// deadline, which keeps its narrower `query_from`, fails the same way.
#[tokio::test]
async fn a_target_in_a_stopped_zone_fails_as_servfail() {
    for how in Stop::BOTH {
        let zones = zone::Zones::new(
            vec![
                listed(
                    "open-test",
                    "open.test.",
                    OPEN,
                    Some(&["0.0.0.0/0", "::/0"]),
                ),
                listed("home-test", "home.test.", HOME, Some(&["192.168.1.0/24"])),
            ],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote");
        let (zones, _) = stopped_as(
            &zones,
            &[(
                zone::ZoneId::new("home-test").expect("an id"),
                Arc::from("damaged"),
            )],
            how,
        );
        let service = DnsService::new().built_with(Settings {
            zones: Arc::new(zones),
            recursion: tadoru_core::Recursion::default(),
            ..settings()
        });
        let open = zone::ZoneId::new("open-test").expect("an id");
        for target in ["nas.home.test", "www.open.test"] {
            let target = Name::from_text(target).expect("a name");
            let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
            assert_eq!(verdict(lookup.await), Ok(Rcode::SERVFAIL), "{target}");
        }
    }
}

/// The lookup for an ANAME whose target goes to a `[[forward]]` passes only where the
/// `query_from` of the owner's zone lies inside `allow_recursion`, and inside
/// `encrypted_allow_recursion` where an encrypted listener reads that list. An open list for
/// the encrypted transports does not stand in for a narrow `allow_recursion`. The refusal
/// names the list.
#[tokio::test]
async fn a_lookup_behind_a_forward_needs_the_owner_inside_each_recursion_list() {
    let (upstream, _) = answering_at(vec![address_of("www.corp.example", [10, 1, 2, 3])]).await;
    let target = Name::from_text("www.corp.example").expect("a name");
    let open = zone::ZoneId::new("open-test").expect("an id");
    let ten = || allowing(ranges(&["10.0.0.0/8"]));
    let refused = |list: RecursionList| {
        Err(Forbidden::Private {
            name: target.clone(),
            list,
            owner: open.clone(),
        })
    };
    let cases = [
        (
            &["0.0.0.0/0", "::/0"][..],
            everybody(),
            true,
            refused(RecursionList::Plain),
        ),
        (
            &["192.168.1.0/24"][..],
            everybody(),
            true,
            Ok(Rcode::NOERROR),
        ),
        (
            &["192.168.1.0/24"][..],
            ten(),
            true,
            refused(RecursionList::Encrypted),
        ),
        (&["192.168.1.0/24"][..], ten(), false, Ok(Rcode::NOERROR)),
    ];
    for (list, encrypted, listener, expected) in cases {
        let zones = zone::Zones::new(
            vec![listed("open-test", "open.test.", OPEN, Some(list))],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote");
        let service = DnsService::new().built_with(Settings {
            zones: Arc::new(zones),
            recursion: tadoru_core::Recursion::default(),
            encrypted_recursion: encrypted.clone(),
            encrypted_listener: listener,
            forwards: tadoru_core::Forwards::of(vec![forward_to_router("corp.example", upstream)]),
            ..settings()
        });
        let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
        assert_eq!(
            verdict(lookup.await),
            expected,
            "{list:?} {encrypted:?} {listener}"
        );
    }
}

/// A recursion list holds the owner's list where its networks together hold it: two halves
/// of `192.168.1.0/24` pass an owner of that network behind a forward, and one half does
/// not, as the check of the set reads it. Two adjacent halves of an IPv6 network hold it
/// too. An owner of IPv4 and IPv6 networks is refused where the list holds the IPv4 one
/// alone. Review found the halves refused, and then asked for the last two.
#[tokio::test]
async fn a_recursion_list_of_two_halves_holds_their_network() {
    let (upstream, _) = answering_at(vec![address_of("www.corp.example", [10, 1, 2, 3])]).await;
    let target = Name::from_text("www.corp.example").expect("a name");
    let open = zone::ZoneId::new("open-test").expect("an id");
    let four = &["192.168.1.0/24"][..];
    for (query_from, lists, passes) in [
        (four, &["192.168.1.0/25", "192.168.1.128/25"][..], true),
        (four, &["192.168.1.0/25"][..], false),
        (&["fd00::/8"][..], &["fd00::/9", "fd80::/9"][..], true),
        (&["192.168.1.0/24", "fd00::/8"][..], four, false),
    ] {
        let zones = zone::Zones::new(
            vec![listed("open-test", "open.test.", OPEN, Some(query_from))],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote");
        let service = DnsService::new().built_with(Settings {
            zones: Arc::new(zones),
            recursion: allowing(ranges(lists)),
            forwards: tadoru_core::Forwards::of(vec![forward_to_router("corp.example", upstream)]),
            ..settings()
        });
        let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
        assert_eq!(
            verdict(lookup.await).is_ok(),
            passes,
            "{query_from:?} {lists:?}"
        );
    }
}

/// The lookup behind a forward reads each recursion list with its deny entries applied,
/// as the check of the set does. A denied subnet inside the
/// `query_from` of the owner is a hole, so the lookup is refused. An allow inside that
/// deny gives part of it back: refused where a hole is left in the owner's networks, and
/// passed where the allow fills them. The encrypted list reads its deny entries too. A
/// list with no `!` decides as before.
#[tokio::test]
async fn a_denied_subnet_inside_the_owner_is_a_hole() {
    let (upstream, _) = answering_at(vec![address_of("www.corp.example", [10, 1, 2, 3])]).await;
    let target = Name::from_text("www.corp.example").expect("a name");
    let open = zone::ZoneId::new("open-test").expect("an id");
    let signed = |texts: &[&str]| {
        let entries = texts
            .iter()
            .map(|text| tadoru_core::AccessEntry::parse(text).expect("an entry"))
            .collect();
        tadoru_core::Recursion::of(tadoru_core::AccessList::new(entries).expect("a list"))
    };
    let ten = &["10.0.0.0/8"][..];
    let holed = &["10.0.0.0/8", "!10.1.2.0/24"][..];
    let refilled = &["10.0.0.0/8", "!10.1.2.0/24", "10.1.2.0/25"][..];
    let wide = &["10.1.0.0/16"][..];
    let narrow = &["10.1.2.0/25"][..];
    let refused = |list| {
        Err(Forbidden::Private {
            name: target.clone(),
            list,
            owner: open.clone(),
        })
    };
    for (query_from, plain, encrypted, expected) in [
        (wide, ten, ten, Ok(Rcode::NOERROR)),
        (wide, holed, ten, refused(RecursionList::Plain)),
        (wide, refilled, ten, refused(RecursionList::Plain)),
        (narrow, refilled, ten, Ok(Rcode::NOERROR)),
        (narrow, holed, ten, refused(RecursionList::Plain)),
        (wide, ten, holed, refused(RecursionList::Encrypted)),
    ] {
        let zones = zone::Zones::new(
            vec![listed("open-test", "open.test.", OPEN, Some(query_from))],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote");
        let service = DnsService::new().built_with(Settings {
            zones: Arc::new(zones),
            recursion: signed(plain),
            encrypted_recursion: signed(encrypted),
            encrypted_listener: true,
            forwards: tadoru_core::Forwards::of(vec![forward_to_router("corp.example", upstream)]),
            ..settings()
        });
        let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
        assert_eq!(
            verdict(lookup.await),
            expected,
            "{query_from:?} {plain:?} {encrypted:?}"
        );
    }
}

/// A target at or below a cut of a zone of this server takes the route of a name that no
/// zone holds, as the query path answers it: a `[[forward]]` below the cut, at it, or above
/// the zone. So the rule of a forward holds there too: an open owner zone is refused, and
/// one inside `allow_recursion` passes. Review found the cut read as the zone alone.
#[tokio::test]
async fn a_target_below_a_cut_is_held_to_the_rule_of_its_forward() {
    let open = zone::ZoneId::new("example-test").expect("an id");
    for (suffix, target) in [
        ("x.lab.example.test", "www.x.lab.example.test"),
        ("lab.example.test", "www.lab.example.test"),
        ("test", "www.lab.example.test"),
    ] {
        let (upstream, _) = answering_at(vec![address_of(target, [10, 1, 2, 3])]).await;
        let target = Name::from_text(target).expect("a name");
        for (list, expected) in [
            (
                &["0.0.0.0/0", "::/0"][..],
                Err(Forbidden::Private {
                    name: target.clone(),
                    list: RecursionList::Plain,
                    owner: open.clone(),
                }),
            ),
            (&["192.168.1.0/24"][..], Ok(Rcode::NOERROR)),
        ] {
            let service = DnsService::new().built_with(Settings {
                zones: cut_zone(""),
                zone_query_from: ranges(list),
                recursion: tadoru_core::Recursion::default(),
                forwards: tadoru_core::Forwards::of(vec![forward_to_router(suffix, upstream)]),
                ..settings()
            });
            let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
            assert_eq!(verdict(lookup.await), expected, "{suffix} {list:?}");
        }
    }
}

/// A target below a cut keeps the rule of the zone that holds the cut, whose `query_from`
/// refuses an outsider there too: an open owner whose target lies
/// below a cut of a narrower zone is refused for that zone, before the forward below the
/// cut is read.
#[tokio::test]
async fn a_target_below_a_cut_keeps_the_rule_of_its_zone() {
    const CUT: &str = "$TTL 300\n\
         @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @      IN NS  ns.example.test.\n\
         ns     IN A   192.168.1.1\n\
         lab    IN NS  ns.lab.example.test.\n\
         ns.lab IN A   192.168.5.2\n";
    let (upstream, _) = answering_at(vec![address_of("www.lab.example.test", [10, 1, 2, 3])]).await;
    let zones = zone::Zones::new(
        vec![
            listed(
                "open-test",
                "open.test.",
                OPEN,
                Some(&["0.0.0.0/0", "::/0"]),
            ),
            listed(
                "example-test",
                "example.test.",
                CUT,
                Some(&["192.168.1.0/24"]),
            ),
        ],
        zone::Served::Upstream,
    )
    .expect("the zones this test wrote");
    let service = DnsService::new().built_with(Settings {
        zones: Arc::new(zones),
        recursion: everybody(),
        forwards: tadoru_core::Forwards::of(vec![forward_to_router("lab.example.test", upstream)]),
        ..settings()
    });
    let open = zone::ZoneId::new("open-test").expect("an id");
    let target = Name::from_text("www.lab.example.test").expect("a name");
    let lookup = service.flatten_lookup_of(&open, &target, RecordType::A);
    assert_eq!(
        verdict(lookup.await),
        Err(Forbidden::Narrower {
            name: target.clone(),
            zone: zone::ZoneId::new("example-test").expect("an id"),
            owner: open,
        })
    );
}

/// A refusal moves `dns_refused_total{reason="zone"}` once. The same name asked from
/// inside the list, and a built-in zone asked from outside it, do not move it.
#[test]
fn a_refusal_moves_the_zone_counter() {
    let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_ZONE);
    let count = recorder.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let service = narrowed(served_zones_from(&[("home-test", "home.test.", HOME)]));
            let nas = query_for(b"\x03nas\x04home\x04test\x00", RecordType::A);
            let refused = answer_as(&service, &nas, OUTSIDE).await;
            assert_eq!(refused.rcode(), Rcode::REFUSED);
            let answered = answer_as(&service, &nas, INSIDE).await;
            assert_eq!(answered.rcode(), Rcode::NOERROR);
            let localhost = query_for(b"\x09localhost\x00", RecordType::A);
            let built_in = answer_as(&service, &localhost, OUTSIDE).await;
            assert_eq!(built_in.rcode(), Rcode::NOERROR);
        });
    });
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

/// `lab.home.arpa`, under the built-in `home.arpa`, and `168.192.in-addr.arpa`, which
/// shadows the built-in zone of the same apex.
const LAB: &str = "$TTL 300\n\
     @   IN SOA ns.lab.home.arpa. admin.lab.home.arpa. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.lab.home.arpa.\n\
     ns  IN A   192.168.1.1\n\
     nas IN A   192.168.1.10\n";
const REVERSE: &str = "$TTL 300\n\
     @    IN SOA ns.lab.home.arpa. admin.lab.home.arpa. ( 1 3600 600 604800 300 )\n\
     @    IN NS  ns.lab.home.arpa.\n\
     10.1 IN PTR nas.lab.home.arpa.\n";

/// The bytes of the answer to `name` of type `qtype` from `client` over UDP.
async fn bytes_of(service: &DnsService, name: &[u8], qtype: RecordType, client: &str) -> Vec<u8> {
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    service.handle(&query_for(name, qtype), ctx, &mut out).await;
    out
}

/// A client outside the list asking a name that a built-in zone covers gets the answer of
/// that zone, byte for byte the answer of a server where the operator wrote no zone there:
/// below `home.arpa`, and at a private reverse range that the operator's zone shadows. The
/// same answer as a sibling name of no zone, and a client inside the list gets the data.
#[tokio::test]
async fn a_built_in_zone_answers_where_it_covers_a_narrowed_zone() {
    let built_in = || {
        Arc::new(zone::Zones::new(Vec::new(), zone::Served::Locally).expect("the built-in zones"))
    };
    let service = DnsService::new().built_with(Settings {
        zones: served_zones_from(&[
            ("lab-home-arpa", "lab.home.arpa.", LAB),
            ("reverse", "168.192.in-addr.arpa.", REVERSE),
        ]),
        built_in_zones: built_in(),
        zone_query_from: ranges(&["192.168.1.0/24"]),
        ..settings()
    });
    let plain = DnsService::new().built_with(Settings {
        zones: served_zones_from(&[]),
        built_in_zones: built_in(),
        ..settings()
    });
    let questions: [(&[u8], RecordType); 2] = [
        (b"\x03nas\x03lab\x04home\x04arpa\x00", RecordType::A),
        (
            b"\x0210\x011\x03168\x03192\x07in-addr\x04arpa\x00",
            RecordType::PTR,
        ),
    ];
    for (name, qtype) in questions {
        let narrowed = bytes_of(&service, name, qtype, OUTSIDE).await;
        let none = bytes_of(&plain, name, qtype, OUTSIDE).await;
        assert_eq!(narrowed, none, "{qtype:?}");
        let inside = bytes_of(&service, name, qtype, INSIDE).await;
        let inside = Message::parse(&inside).expect("a response");
        assert_eq!(inside.answers.len(), 1, "{qtype:?}: {inside:?}");
    }
    let lab = bytes_of(
        &service,
        b"\x03nas\x03lab\x04home\x04arpa\x00",
        RecordType::A,
        OUTSIDE,
    )
    .await;
    let other = bytes_of(
        &service,
        b"\x03nas\x03oth\x04home\x04arpa\x00",
        RecordType::A,
        OUTSIDE,
    )
    .await;
    let (lab, other) = (
        Message::parse(&lab).expect("a response"),
        Message::parse(&other).expect("a response"),
    );
    assert_eq!(lab.rcode(), Rcode::NXDOMAIN, "{lab:?}");
    assert_eq!(
        (lab.rcode(), lab.flags, &lab.authorities),
        (other.rcode(), other.flags, &other.authorities),
        "the sibling of no zone"
    );
}

/// `corp.example.com`, with data at `nas` and a cut at `lab`, under no built-in zone.
const CORP: &str = "$TTL 300\n\
     @      IN SOA ns.corp.example.com. admin.corp.example.com. ( 1 3600 600 604800 300 )\n\
     @      IN NS  ns.corp.example.com.\n\
     ns     IN A   192.0.2.53\n\
     nas    IN A   192.0.2.10\n\
     lab    IN NS  ns.lab.corp.example.com.\n\
     ns.lab IN A   192.0.2.54\n";

/// `lab.home.arpa`, under the built-in `home.arpa`, with a cut at `sub`.
const LAB_CUT: &str = "$TTL 300\n\
     @      IN SOA ns.lab.home.arpa. admin.lab.home.arpa. ( 1 3600 600 604800 300 )\n\
     @      IN NS  ns.lab.home.arpa.\n\
     ns     IN A   192.168.1.1\n\
     sub    IN NS  ns.sub.lab.home.arpa.\n\
     ns.sub IN A   192.168.1.2\n";

/// An upstream on a socket of its own that answers every question with `records`, its
/// address, and how many questions it got.
async fn answering_at(records: Vec<Record<'static>>) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .expect("a socket");
    let local = socket.local_addr().expect("an address");
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.answers = records.clone();
            let mut out = Vec::new();
            reply.write(&mut out).expect("a reply");
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// The bytes of the answer to `query` from `client` over UDP.
async fn raw(service: &DnsService, query: &[u8], client: &str) -> Vec<u8> {
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    service.handle(query, ctx, &mut out).await;
    out
}

/// A client with recursion and outside the list gets REFUSED for every name of the zone
/// that no forward and no built-in zone covers: below a cut with RD set and clear, a DS
/// question at the cut, and a name of the zone itself. None of them is asked about
/// anywhere, so the names stay inside. The same client is asked about for a name of no
/// zone, and a client inside the list gets the data of the zone.
#[tokio::test]
async fn an_outsider_with_recursion_is_refused_and_nothing_leaves() {
    let record = address_of("www.lab.corp.example.com", [203, 0, 113, 7]);
    let (upstream, asked) = answering_at(vec![record]).await;
    let narrowed = DnsService::new().built_with(Settings {
        zones: zones_from(&[("corp", "corp.example.com.", CORP)]),
        built_in_zones: Arc::new(
            zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("the built-in zones"),
        ),
        zone_query_from: ranges(&["192.168.1.0/24"]),
        forwarding: Forwarding::to(vec![Upstream::udp([upstream])]),
        ..settings()
    });
    let below = query_for(
        b"\x03www\x03lab\x04corp\x07example\x03com\x00",
        RecordType::A,
    );
    let mut iterative = below.clone();
    iterative[2] &= !0x01;
    let ds = query_for(b"\x03lab\x04corp\x07example\x03com\x00", RecordType::DS);
    let nas = query_for(b"\x03nas\x04corp\x07example\x03com\x00", RecordType::A);
    for query in [&below, &iterative, &ds, &nas] {
        let refused = raw(&narrowed, query, OUTSIDE).await;
        let refused = Message::parse(&refused).expect("a response");
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{:?}", refused.questions);
        assert!(refused.answers.is_empty() && refused.authorities.is_empty());
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a name of the zone left");
    let elsewhere = query_for(b"\x03www\x07example\x03net\x00", RecordType::A);
    raw(&narrowed, &elsewhere, OUTSIDE).await;
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "a name of no zone is asked"
    );
    let inside = raw(&narrowed, &nas, INSIDE).await;
    let inside = Message::parse(&inside).expect("a response");
    assert!(inside.flags.authoritative(), "{inside:?}");
    assert_eq!(inside.answers.len(), 1);
}

/// A `[[forward]]` below a cut of a zone under `home.arpa` beats the built-in zone, as
/// it does on a server without the zone: an outsider with recursion gets the answer of
/// the forward, and a stranger the refusal of recursion, byte for byte the answers of a
/// server without the zone. Review found the built-in zone answering first.
#[tokio::test]
async fn a_forward_below_a_cut_beats_the_built_in_zone() {
    let record = address_of("www.sub.lab.home.arpa", [192, 168, 2, 7]);
    for recursion in [everybody(), tadoru_core::Recursion::default()] {
        let served = |zones: Arc<zone::Zones>, to: std::net::SocketAddr| {
            DnsService::new().built_with(Settings {
                zones,
                built_in_zones: Arc::new(
                    zone::Zones::new(Vec::new(), zone::Served::Upstream)
                        .expect("the built-in zones"),
                ),
                zone_query_from: ranges(&["192.168.1.0/24"]),
                forwards: tadoru_core::Forwards::of(vec![forward_to_router(
                    "sub.lab.home.arpa",
                    to,
                )]),
                recursion: recursion.clone(),
                ..settings()
            })
        };
        let (here, _) = answering_at(vec![record.clone()]).await;
        let (there, _) = answering_at(vec![record.clone()]).await;
        let narrowed = served(zones_from(&[("lab", "lab.home.arpa.", LAB_CUT)]), here);
        let without = served(zones_from(&[]), there);
        let query = query_for(b"\x03www\x03sub\x03lab\x04home\x04arpa\x00", RecordType::A);
        let answer = raw(&narrowed, &query, OUTSIDE).await;
        assert_eq!(answer, raw(&without, &query, OUTSIDE).await);
        let answer = Message::parse(&answer).expect("a response");
        let expected = match recursion.allows(OUTSIDE.parse().expect("an address")) {
            true => (Rcode::NOERROR, 1),
            false => (Rcode::REFUSED, 0),
        };
        assert_eq!((answer.rcode(), answer.answers.len()), expected);
    }
}

/// A zone of an operator from `text`, with `list` as its own `query_from` where it names
/// one.
fn listed(id: &str, apex: &str, text: &str, list: Option<&[&str]>) -> zone::Zone {
    zone::Zone::read(
        zone::ZoneId::new(id).expect("an id this test wrote"),
        Name::from_text(apex).expect("a name this test wrote"),
        text,
    )
    .expect("a zone this test wrote")
    .with_overrides(zone::Overrides::new(None, None, list.map(ranges)))
}

/// `open.test`, which holds an alias into `home.test`.
const OPEN: &str = "$TTL 300\n\
     @   IN SOA ns.open.test. admin.open.test. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.open.test.\n\
     ns  IN A   192.0.2.1\n\
     www IN CNAME nas.home.test.\n";

/// The list of a zone's `zone.toml` wins over `[zones]`, both ways: an open zone under a
/// narrowed table answers a stranger, and a narrowed zone under an open table refuses it.
#[tokio::test]
async fn the_list_of_a_zone_wins_over_the_table() {
    let nas = query_for(b"\x03nas\x04home\x04test\x00", RecordType::A);
    for (table, zone_list, rcode) in [
        (
            &["192.168.1.0/24"][..],
            Some(&["0.0.0.0/0", "::/0"][..]),
            Rcode::NOERROR,
        ),
        (
            &["0.0.0.0/0", "::/0"][..],
            Some(&["192.168.1.0/24"][..]),
            Rcode::REFUSED,
        ),
        (&["192.168.1.0/24"][..], None, Rcode::REFUSED),
    ] {
        let zones = zone::Zones::new(
            vec![listed("home-test", "home.test.", HOME, zone_list)],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote");
        let service = DnsService::new().built_with(Settings {
            zones: Arc::new(zones),
            zone_query_from: ranges(table),
            recursion: tadoru_core::Recursion::default(),
            ..settings()
        });
        let answer = answer_as(&service, &nas, OUTSIDE).await;
        assert_eq!(answer.rcode(), rcode, "{table:?} {zone_list:?}");
    }
}

/// A chase from a zone the client may ask into a zone that it may not stops there: the
/// alias, REFUSED, AA clear, and code 18 over a connection alone. A client inside both
/// lists gets the whole chain.
#[tokio::test]
async fn a_chase_into_a_narrower_zone_stops_with_its_alias() {
    let zones = zone::Zones::new(
        vec![
            listed(
                "open-test",
                "open.test.",
                OPEN,
                Some(&["0.0.0.0/0", "::/0"]),
            ),
            listed("home-test", "home.test.", HOME, Some(&["192.168.1.0/24"])),
        ],
        zone::Served::Upstream,
    )
    .expect("the zones this test wrote");
    let service = DnsService::new().built_with(Settings {
        zones: Arc::new(zones),
        recursion: tadoru_core::Recursion::default(),
        ..settings()
    });
    let www: &[u8] = b"\x03www\x04open\x04test\x00";
    for (transport, codes_wanted) in [(Transport::Udp, 0), (Transport::Tcp, 1)] {
        let (refused, ..) = asked(&service, www, RecordType::A, true, (OUTSIDE, transport)).await;
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{transport:?}");
        assert!(!refused.flags.authoritative(), "AA on a refusal");
        let types: Vec<RecordType> = refused.answers.iter().map(Record::record_type).collect();
        assert_eq!(types, [RecordType::CNAME], "{transport:?}");
        assert_eq!(codes(&refused).len(), codes_wanted, "{transport:?}");
        if codes_wanted == 1 {
            assert_eq!(codes(&refused), [18]);
        }
    }
    let (whole, ..) = asked(&service, www, RecordType::A, true, (INSIDE, Transport::Udp)).await;
    assert_eq!(whole.rcode(), Rcode::NOERROR);
    let types: Vec<RecordType> = whole.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
}

/// A DS question at the apex of a zone that this server holds below another goes to the
/// zone above, which holds the DS set at its cut. It is answered only to a client inside the
/// lists of both zones, so a zone above a narrowed zone does not answer for it, and a
/// narrowed zone above an open one keeps its data too. With a DS set and without one, an
/// outsider gets REFUSED and an insider gets the set or NODATA.
#[tokio::test]
async fn a_ds_question_at_a_narrowed_child_needs_both_lists() {
    let parent = |ds: bool| {
        let mut text = String::from(
            "$TTL 300\n\
             @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @      IN NS  ns.example.test.\n\
             ns     IN A   192.0.2.1\n\
             lab    IN NS  ns.lab.example.test.\n\
             ns.lab IN A   192.0.2.2\n",
        );
        if ds {
            text.push_str(
                "lab IN DS 12345 13 2 \
                 2BB183AF5F22588179A53B0A98631FAD1A292118EE1C2C4B4C6D1E2B3C4D5E6F\n",
            );
        }
        text
    };
    const CHILD: &str = "$TTL 300\n\
         @  IN SOA ns.lab.example.test. admin.lab.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.lab.example.test.\n\
         ns IN A   192.0.2.2\n";
    let narrow: &[&str] = &["192.168.1.0/24"];
    let open: &[&str] = &["0.0.0.0/0", "::/0"];
    let ds = query_for(b"\x03lab\x07example\x04test\x00", RecordType::DS);
    for (parent_list, child_list) in [(open, narrow), (narrow, open)] {
        for with_ds in [true, false] {
            let zones = zone::Zones::new(
                vec![
                    listed(
                        "example-test",
                        "example.test.",
                        &parent(with_ds),
                        Some(parent_list),
                    ),
                    listed(
                        "lab-example-test",
                        "lab.example.test.",
                        CHILD,
                        Some(child_list),
                    ),
                ],
                zone::Served::Upstream,
            )
            .expect("the zones this test wrote");
            let service = DnsService::new().built_with(Settings {
                zones: Arc::new(zones),
                recursion: tadoru_core::Recursion::default(),
                ..settings()
            });
            let case = format!("{parent_list:?} above {child_list:?}, DS {with_ds}");
            let outsider = answer_as(&service, &ds, OUTSIDE).await;
            assert_eq!(outsider.rcode(), Rcode::REFUSED, "{case}");
            assert!(outsider.answers.is_empty() && outsider.authorities.is_empty());
            let insider = answer_as(&service, &ds, INSIDE).await;
            assert_eq!(insider.rcode(), Rcode::NOERROR, "{case}");
            assert_eq!(insider.answers.len(), usize::from(with_ds), "{case}");
        }
    }
}

/// A refusal partway through a chase keeps the aliases that led to it, with AA clear, and
/// code 18 over a connection alone, at the constructor of the answer. The chase test
/// above drives the same answer from the wire.
#[test]
fn a_refusal_partway_through_a_chase_keeps_its_aliases_with_aa_clear() {
    let alias = Record::new(
        Name::from_text("www.example.test").expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Cname(Name::from_text("nas.home.test").expect("a name")),
    );
    for (transport, codes) in [(Transport::Tcp, 1), (Transport::Udp, 0)] {
        let refused = Answer::refused_in_zone(vec![alias.clone()], transport);
        assert_eq!(refused.rcode, Rcode::REFUSED);
        assert!(!refused.authoritative, "AA on a refusal");
        assert_eq!(refused.records, std::slice::from_ref(&alias));
        assert!(refused.authorities.is_empty() && refused.additionals.is_empty());
        assert_eq!(refused.extended.len(), codes, "{transport:?}");
    }
}

/// The list reads the address that a trusted PROXY header names, and not the peer. Two
/// balancers in `proxy_protocol_from`, one inside the list and one outside it, each name a
/// client: a client outside the list is refused through the balancer inside it, and a
/// client inside the list is answered through the balancer outside it.
#[tokio::test]
async fn the_list_reads_the_address_that_a_proxy_names() {
    let inside_balancer = "192.168.1.60";
    let outside_balancer = "198.51.100.60";
    let service = DnsService::new().built_with(Settings {
        zones: zones_from(&[("home-test", "home.test.", HOME)]),
        zone_query_from: ranges(&["192.168.1.0/24"]),
        recursion: tadoru_core::Recursion::default(),
        proxy_protocol_from: ranges(&[inside_balancer, outside_balancer]),
        ..settings()
    });
    let query = query_for(b"\x03nas\x04home\x04test\x00", RecordType::A);
    for (peer, claimed, rcode) in [
        (inside_balancer, OUTSIDE, Rcode::REFUSED),
        (outside_balancer, INSIDE, Rcode::NOERROR),
        (inside_balancer, INSIDE, Rcode::NOERROR),
        (outside_balancer, OUTSIDE, Rcode::REFUSED),
    ] {
        let peer: std::net::IpAddr = peer.parse().expect("an address");
        let ctx = context(Transport::Udp)
            .with_client(crate::tests::peer(SocketAddr::new(peer, 53535)))
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
            .with_client_address(claimed.parse().expect("an address"))
            .expect("a claim this test makes");
        let mut out = Vec::new();
        let response = service.handle(&query, ctx, &mut out).await;
        assert_eq!(response, Response::Answered, "{peer} naming {claimed}");
        let message = Message::parse(&out).expect("a response");
        assert_eq!(message.rcode(), rcode, "{peer} naming {claimed}");
    }
}

/// A withheld name gives SERVFAIL to every client that this server resolves for, also to one that
/// the `query_from` of `[zones]` leaves out. Such a client goes past a zone to the forward or to
/// the zone of this build at the name, and neither may answer for a name that was served signed.
/// The control: with nothing withheld, the forward and the built-in zone answer that client.
/// Break: a withheld name with no list of its own.
#[tokio::test]
async fn a_withheld_name_answers_no_client_outside_the_list() {
    for (case, apex, asked_for) in [
        ("a forward", "lab.example.net", "www.lab.example.net"),
        (
            "a zone of this build",
            "10.in-addr.arpa",
            "1.0.0.10.in-addr.arpa",
        ),
    ] {
        for withheld in [true, false] {
            let (router, routed) =
                answering_upstream(vec![address_of(asked_for, [203, 0, 113, 11])]).await;
            let names = [(name_of(apex), Arc::from("signed-before: a test"))];
            let bare = served_zones_from(&[("home-test", "home.test.", HOME)]);
            let zones = match withheld {
                true => Arc::new(bare.with_withheld(&names)),
                false => bare,
            };
            let forwards = match case {
                "a forward" => vec![forward_to(apex, socket_at(&router.addresses()[0]))],
                _ => Vec::new(),
            };
            let service = DnsService::new().built_with(Settings {
                zones,
                forwards: tadoru_core::Forwards::of(forwards),
                zone_query_from: ranges(&["192.168.1.0/24"]),
                ..settings()
            });
            for client in [INSIDE, OUTSIDE] {
                let name = wire_of(asked_for);
                let from = (client, Transport::Udp);
                let (message, ..) = asked(&service, &name, RecordType::A, true, from).await;
                let is_failure = message.rcode() == Rcode::SERVFAIL;
                assert_eq!(is_failure, withheld, "{case}, {client}: {message:?}");
            }
            let heard = routed.load(Ordering::Relaxed) > 0;
            assert_eq!(heard, case == "a forward" && !withheld, "{case}");
        }
    }
}
