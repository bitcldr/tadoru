#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

fn peer(text: &str) -> PeerName {
    PeerName::parse(text).unwrap()
}

fn host(text: &str) -> HostName {
    match peer(text) {
        PeerName::Host(host) => host,
        PeerName::Address(address) => panic!("{address} is not a name"),
    }
}

fn socket(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn proxy() -> Proxy {
    Proxy::new(ProxyKind::Socks5, socket("192.0.2.10:9050")).unwrap()
}

/// The route through [`proxy`], with no user.
fn proxied() -> Route {
    Route::Proxy {
        proxy: proxy(),
        user: None,
    }
}

/// Routes through [`proxy`] for every kind, with `bypass` read as the file writes it.
fn routes(bypass: &[&str]) -> Routes {
    let bypass = bypass
        .iter()
        .map(|text| Bypass::parse(text).unwrap())
        .collect();
    let kinds = vec![
        RequestKind::Blocklists,
        RequestKind::Acme,
        RequestKind::Updates,
        RequestKind::Forwarders,
    ];
    Routes::new(Some(proxy()), kinds, bypass, None).unwrap()
}

fn select(routes: &Routes, target: &Target) -> Result<Route, RouteProblem> {
    routes.select(RequestKind::Blocklists, target)
}

fn of_host(text: &str, port: u16) -> Target {
    Target::host(peer(text), port)
}

fn of_entry(text: &str) -> Target {
    Target::forwarder(&Forwarder::parse(text).unwrap())
}

#[test]
fn a_suffix_holds_its_name_and_each_name_under_it_by_labels() {
    let lan = routes(&["lan"]);
    for direct in ["nas.lan", "lan", "a.b.nas.lan", "NAS.Lan."] {
        assert_eq!(
            select(&lan, &of_host(direct, 443)),
            Ok(Route::Direct),
            "{direct}"
        );
    }
    for through in ["plan", "lan.example", "nas.plan", "nas-lan"] {
        assert_eq!(
            select(&lan, &of_host(through, 443)),
            Ok(proxied()),
            "{through}"
        );
    }
    // The control: with no entry, the name that went direct takes the proxy.
    assert_eq!(
        select(&routes(&[]), &of_host("nas.lan", 443)),
        Ok(proxied())
    );
}

#[test]
fn a_name_destination_is_never_tested_against_a_subnet() {
    let every_address = routes(&["0.0.0.0/0", "::/0"]);
    assert_eq!(
        select(&every_address, &of_host("dns.example", 443)),
        Ok(proxied())
    );
    let named = Target::new(
        peer("dns.example"),
        vec![Destination::Name {
            host: host("dns.example"),
            port: 853,
        }],
    )
    .unwrap();
    assert_eq!(select(&every_address, &named), Ok(proxied()));
    // The control: an address destination in the same list goes direct.
    for address in ["192.0.2.1", "2001:db8::1"] {
        assert_eq!(
            select(&every_address, &of_host(address, 443)),
            Ok(Route::Direct),
            "{address}"
        );
    }
}

#[test]
fn loopback_goes_direct_and_the_address_of_the_proxy_has_no_exception() {
    let none = routes(&[]);
    for direct in [
        "127.0.0.1",
        "127.8.9.10",
        "::1",
        "localhost",
        "dns.localhost",
    ] {
        assert_eq!(
            select(&none, &of_host(direct, 53)),
            Ok(Route::Direct),
            "{direct}"
        );
    }
    let mapped = Target::new(
        peer("::ffff:127.0.0.1"),
        vec![Destination::Address(socket("[::ffff:127.0.0.1]:53"))],
    )
    .unwrap();
    assert_eq!(select(&none, &mapped), Ok(Route::Direct));
    assert_eq!(
        select(&none, &of_entry("tls://dns.lan (127.0.0.1, ::1)")),
        Ok(Route::Direct)
    );
    // The proxy itself, and another port of its machine: through the proxy, as any target.
    for through in ["192.0.2.10:9050", "192.0.2.10:53"] {
        assert_eq!(
            select(&none, &of_entry(through)),
            Ok(proxied()),
            "{through}"
        );
    }
    // Names that only look like loopback, and an identity of loopback at another address.
    for through in ["localhost.example", "mylocalhost"] {
        assert_eq!(
            select(&none, &of_host(through, 53)),
            Ok(proxied()),
            "{through}"
        );
    }
    assert_eq!(
        select(&none, &of_entry("tls://localhost (192.0.2.1)")),
        Ok(proxied())
    );
}

#[test]
fn a_forwarder_whose_name_the_bypass_list_holds_goes_direct_by_the_one_selector() {
    let entry = Forwarder::parse("quic://dns.lan (192.0.2.1)").unwrap();
    let lan = routes(&["lan"]);
    // The check of the revision and each connection select on the same target, the entry's.
    let target = Target::forwarder(&entry);
    assert_eq!(
        lan.select(RequestKind::Forwarders, &target),
        Ok(Route::Direct)
    );
    assert_eq!(
        target.destinations(),
        [Destination::Address(socket("192.0.2.1:853"))]
    );
    // The controls: the address as a target of its own takes the proxy, and so does the entry
    // with no entry in the list.
    let one_address = Target::host(PeerName::Address("192.0.2.1".parse().unwrap()), 853);
    assert_eq!(
        lan.select(RequestKind::Forwarders, &one_address),
        Ok(proxied())
    );
    assert_eq!(
        routes(&[]).select(RequestKind::Forwarders, &target),
        Ok(proxied())
    );
}

#[test]
fn a_target_whose_destinations_split_is_refused() {
    let target = of_entry("tls://dns.example (192.0.2.1, 198.51.100.1)");
    assert_eq!(
        select(&routes(&["192.0.2.0/24"]), &target),
        Err(RouteProblem::Split {
            identity: peer("dns.example"),
            direct: Destination::Address(socket("192.0.2.1:853")),
            proxied: Destination::Address(socket("198.51.100.1:853")),
        })
    );
    let loopback_and_not = of_entry("tls://dns.example (198.51.100.1, 127.0.0.1)");
    assert_eq!(
        select(&routes(&[]), &loopback_and_not),
        Err(RouteProblem::Split {
            identity: peer("dns.example"),
            direct: Destination::Address(socket("127.0.0.1:853")),
            proxied: Destination::Address(socket("198.51.100.1:853")),
        })
    );
    // The controls: every address held, none held, and the identity held.
    let both = routes(&["192.0.2.0/24", "198.51.100.1"]);
    assert_eq!(select(&both, &target), Ok(Route::Direct));
    assert_eq!(select(&routes(&[]), &target), Ok(proxied()));
    let by_name = routes(&["example", "192.0.2.0/24"]);
    assert_eq!(select(&by_name, &target), Ok(Route::Direct));
}

#[test]
fn a_name_under_onion_with_a_direct_route_is_refused() {
    let onion = of_host("Resolver.ONION.", 443);
    let refused = Err(RouteProblem::OnionDirect(host("resolver.onion")));
    assert_eq!(select(&Routes::direct(), &onion), refused);
    let only_acme = Routes::new(Some(proxy()), vec![RequestKind::Acme], vec![], None).unwrap();
    assert_eq!(only_acme.select(RequestKind::Forwarders, &onion), refused);
    // Built by hand, since `Target::new` refuses a name apart from the identity.
    let under_destination = Target {
        identity: peer("dns.example"),
        destinations: vec![Destination::Name {
            host: host("dns.onion"),
            port: 443,
        }],
    };
    assert_eq!(
        select(&Routes::direct(), &under_destination),
        Err(RouteProblem::OnionDirect(host("dns.onion")))
    );
    // The controls: through the proxy, and a name that ends in the letters alone.
    assert_eq!(only_acme.select(RequestKind::Acme, &onion), Ok(proxied()));
    assert_eq!(
        select(&Routes::direct(), &of_host("notonion", 443)),
        Ok(Route::Direct)
    );
}

/// An entry that a SOCKS5 proxy resolves has no address, so its one destination is its name at
/// its port, and an onion service of that form goes through the proxy alone.
#[test]
fn a_named_entry_is_its_name_at_its_port() {
    let entry = |name: &str, port| {
        Forwarder::Encrypted(
            crate::EncryptedForwarder::by_proxy(crate::Encryption::Tls, host(name), port).unwrap(),
        )
    };
    let target = Target::forwarder(&entry("dns.example", Some(8853)));
    assert_eq!(target.identity(), &peer("dns.example"));
    assert_eq!(
        target.destinations(),
        [Destination::Name {
            host: host("dns.example"),
            port: 8853,
        }]
    );
    // A bypass of its name sends it direct, and its address cannot match, because it has none.
    assert_eq!(
        routes(&["example"]).select(RequestKind::Forwarders, &target),
        Ok(Route::Direct)
    );
    assert_eq!(
        routes(&["0.0.0.0/0"]).select(RequestKind::Forwarders, &target),
        Ok(proxied())
    );
    let onion = Target::forwarder(&entry("resolver.onion", None));
    assert_eq!(
        Routes::direct().select(RequestKind::Forwarders, &onion),
        Err(RouteProblem::OnionDirect(host("resolver.onion")))
    );
    assert_eq!(
        routes(&[]).select(RequestKind::Forwarders, &onion),
        Ok(proxied())
    );
}

#[test]
fn a_kind_outside_the_list_and_no_proxy_go_direct() {
    let target = of_host("dns.example", 443);
    let user = Some("marker-user".to_owned());
    let only_acme = Routes::new(Some(proxy()), vec![RequestKind::Acme], vec![], user).unwrap();
    for kind in [
        RequestKind::Blocklists,
        RequestKind::Updates,
        RequestKind::Forwarders,
    ] {
        assert_eq!(
            only_acme.select(kind, &target),
            Ok(Route::Direct),
            "{kind:?}"
        );
    }
    let through = only_acme.select(RequestKind::Acme, &target).unwrap();
    assert_eq!(
        through,
        Route::Proxy {
            proxy: proxy(),
            user: Some("marker-user".to_owned())
        }
    );
    for output in [
        format!("{through:?}"),
        format!("{through:#?}"),
        format!("{only_acme:?}"),
        format!("{only_acme:#?}"),
    ] {
        assert!(!output.contains("marker"), "{output}");
        assert!(output.contains("\"set\""), "{output}");
    }
    let none = Routes::new(None, vec![RequestKind::Acme], vec![], None).unwrap();
    assert_eq!(none.select(RequestKind::Acme, &target), Ok(Route::Direct));
}

#[test]
fn an_entry_is_refused_where_it_cannot_mean_one_thing() {
    for (text, problem) in [
        (".lan", BypassProblem::LeadingDot(".lan".to_owned())),
        (".", BypassProblem::LeadingDot(".".to_owned())),
        ("onion", BypassProblem::UnderOnion(host("onion"))),
        ("Dns.Onion.", BypassProblem::UnderOnion(host("dns.onion"))),
        (
            "10.1.2.3/8",
            BypassProblem::NotAnEntry("10.1.2.3/8".to_owned()),
        ),
        ("[::1]", BypassProblem::NotAnEntry("[::1]".to_owned())),
        ("nas lan", BypassProblem::NotAnEntry("nas lan".to_owned())),
        ("", BypassProblem::NotAnEntry(String::new())),
        ("lan/24", BypassProblem::NotAnEntry("lan/24".to_owned())),
    ] {
        assert_eq!(Bypass::parse(text), Err(problem), "{text:?}");
    }
    for twice in [
        ["lan", "LAN."],
        ["10.0.0.1", "10.0.0.1/32"],
        ["::ffff:10.0.0.0/104", "10.0.0.0/8"],
    ] {
        let entries = twice
            .iter()
            .map(|text| Bypass::parse(text).unwrap())
            .collect();
        assert_eq!(
            Routes::new(Some(proxy()), vec![], entries, None),
            Err(BypassProblem::NamedTwice(Bypass::parse(twice[1]).unwrap())),
            "{twice:?}"
        );
    }
    // The controls: a name under another, and a range inside another, are two entries.
    for pair in [["lan", "nas.lan"], ["10.0.0.0/8", "10.0.0.0/16"]] {
        let entries = pair
            .iter()
            .map(|text| Bypass::parse(text).unwrap())
            .collect();
        assert!(
            Routes::new(Some(proxy()), vec![], entries, None).is_ok(),
            "{pair:?}"
        );
    }
}

#[test]
fn a_mapped_range_and_a_mapped_destination_take_their_ipv4_form() {
    let mapped = Bypass::parse("::ffff:192.0.2.0/120").unwrap();
    assert_eq!(mapped.to_string(), "192.0.2.0/24");
    // An entry built by hand is brought to the same form, and so is a destination.
    let by_hand = Bypass::Range(IpNet::parse("::FFFF:192.0.2.0/120").unwrap());
    let built = Routes::new(Some(proxy()), vec![RequestKind::Acme], vec![by_hand], None).unwrap();
    assert_eq!(built.bypass(), [Bypass::parse("192.0.2.0/24").unwrap()]);
    let target = Target::new(
        peer("dns.example"),
        vec![Destination::Address(socket("[::ffff:192.0.2.5]:443"))],
    )
    .unwrap();
    assert_eq!(
        target.destinations(),
        [Destination::Address(socket("192.0.2.5:443"))]
    );
    assert_eq!(built.select(RequestKind::Acme, &target), Ok(Route::Direct));
    let onion_by_hand = Bypass::Suffix(host("x.onion"));
    assert_eq!(
        Routes::new(None, vec![], vec![onion_by_hand], None),
        Err(BypassProblem::UnderOnion(host("x.onion")))
    );
}

#[test]
fn a_proxy_is_an_address_that_a_connection_can_reach() {
    for refused in [
        "192.0.2.10:0",
        "0.0.0.0:9050",
        "[::]:9050",
        "[::ffff:0.0.0.0]:9050",
    ] {
        assert_eq!(
            Proxy::new(ProxyKind::Http, socket(refused)),
            None,
            "{refused}"
        );
    }
    let mapped = Proxy::new(ProxyKind::Socks5, socket("[::ffff:127.0.0.1]:9050")).unwrap();
    assert_eq!(mapped.to_string(), "socks5://127.0.0.1:9050");
    let six = Proxy::new(ProxyKind::Http, socket("[2001:db8::1]:3128")).unwrap();
    assert_eq!(six.to_string(), "http://[2001:db8::1]:3128");
}

#[test]
fn a_target_has_at_least_one_destination() {
    assert_eq!(Target::new(peer("dns.example"), vec![]), None);
}

/// A generator of the property test, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        (self.next() >> 11) % bound
    }

    fn chance(&mut self) -> bool {
        self.below(2) == 0
    }
}

/// A drawn entry: a text in some spelling of it, and its normal form, written by hand.
fn draw(draws: &mut Draws) -> (String, String) {
    match draws.below(3) {
        0 => {
            let labels: Vec<String> = (0..=draws.below(3))
                .map(|_| {
                    let length = 1 + draws.below(6);
                    let mut label: String = (0..length)
                        .map(|_| {
                            char::from(
                                b"abcdefghijklmnopqrstuvwxyz0123456789-"[draws.below(37) as usize],
                            )
                        })
                        .collect();
                    // A label starts with a letter and ends with a letter, so none is refused.
                    label.replace_range(..1, "q");
                    if label.ends_with('-') {
                        label.push('z');
                    }
                    label
                })
                .collect();
            let normal = labels.join(".");
            let mut spelled: String = normal
                .chars()
                .map(|letter| match draws.chance() {
                    true => letter.to_ascii_uppercase(),
                    false => letter,
                })
                .collect();
            if draws.chance() {
                spelled.push('.');
            }
            (spelled, normal)
        }
        1 => {
            let prefix = draws.below(33) as u32;
            let bits = (draws.next() as u32) & u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            let four = Ipv4Addr::from(bits);
            let normal = match prefix {
                32 => four.to_string(),
                _ => format!("{four}/{prefix}"),
            };
            let spelled = match draws.chance() {
                true => format!("::FFFF:{four}/{}", prefix + 96),
                false => format!("{four}/{prefix}"),
            };
            (spelled, normal)
        }
        _ => {
            let prefix = draws.below(129) as u32;
            let raw = (u128::from(draws.next()) << 64) | u128::from(draws.next());
            let mut bits = raw & u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            if Ipv6Addr::from(bits).to_ipv4_mapped().is_some() {
                bits ^= 1 << 127;
            }
            let six = Ipv6Addr::from(bits);
            let normal = match prefix {
                128 => six.to_string(),
                _ => format!("{six}/{prefix}"),
            };
            (format!("{six}/{prefix}").to_uppercase(), normal)
        }
    }
}

#[test]
fn the_normal_form_of_an_entry_is_its_own_normal_form() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut mapped = 0;
    for _ in 0..20_000 {
        let (spelled, normal) = draw(&mut draws);
        mapped += usize::from(spelled.starts_with("::FFFF"));
        let entry =
            Bypass::parse(&spelled).unwrap_or_else(|problem| panic!("{spelled}: {problem}"));
        assert_eq!(entry.to_string(), normal, "{spelled}");
        assert_eq!(Bypass::parse(&normal), Ok(entry), "{spelled}");
    }
    assert!(mapped > 1_000, "{mapped}");
    // Over text of any shape: whatever reads, its normal form reads back to it.
    let alphabet = b"aZ09.-:/f[]";
    for _ in 0..20_000 {
        let text: String = (0..draws.below(12))
            .map(|_| char::from(alphabet[draws.below(alphabet.len() as u64) as usize]))
            .collect();
        if let Ok(entry) = Bypass::parse(&text) {
            let normal = entry.to_string();
            assert_eq!(Bypass::parse(&normal), Ok(entry), "{text:?}");
            assert_eq!(
                Bypass::parse(&normal).unwrap().to_string(),
                normal,
                "{text:?}"
            );
        }
    }
}

/// The name `nas.lan` at `port`.
fn nas(port: u16) -> Destination {
    Destination::Name {
        host: host("nas.lan"),
        port,
    }
}

#[test]
fn a_suffix_tests_the_identity_alone_and_never_a_name_destination() {
    let lan = routes(&["lan"]);
    // Built by hand, since `Target::new` refuses them.
    let other_name = Target {
        identity: peer("dns.example"),
        destinations: vec![nas(443)],
    };
    assert_eq!(select(&lan, &other_name), Ok(proxied()));
    let two_names = Target {
        identity: peer("dns.example"),
        destinations: vec![
            nas(443),
            Destination::Name {
                host: host("other.example"),
                port: 443,
            },
        ],
    };
    assert_eq!(select(&lan, &two_names), Ok(proxied()));
    let address_identity = Target {
        identity: peer("192.0.2.1"),
        destinations: vec![nas(443)],
    };
    assert_eq!(select(&lan, &address_identity), Ok(proxied()));
    // `Target::new` refuses a name destination apart from the host of the identity.
    assert_eq!(Target::new(peer("dns.example"), vec![nas(443)]), None);
    assert_eq!(Target::new(peer("192.0.2.1"), vec![nas(443)]), None);
    // The control: the name as its own identity goes direct.
    let same = Target::new(peer("NAS.lan."), vec![nas(443)]).unwrap();
    assert_eq!(select(&lan, &same), Ok(Route::Direct));
}

#[test]
fn every_constructor_keeps_a_destination_and_none_at_all_is_never_direct() {
    let built = [
        Target::new(
            peer("dns.example"),
            vec![Destination::Address(socket("192.0.2.1:853"))],
        )
        .unwrap(),
        of_host("dns.example", 443),
        of_host("192.0.2.1", 443),
        of_entry("192.0.2.1:53"),
        of_entry("tls://dns.example (192.0.2.1, 192.0.2.2)"),
    ];
    let expected: [&[Destination]; 5] = [
        &[Destination::Address(socket("192.0.2.1:853"))],
        &[Destination::Name {
            host: host("dns.example"),
            port: 443,
        }],
        &[Destination::Address(socket("192.0.2.1:443"))],
        &[Destination::Address(socket("192.0.2.1:53"))],
        &[
            Destination::Address(socket("192.0.2.1:853")),
            Destination::Address(socket("192.0.2.2:853")),
        ],
    ];
    for (target, destinations) in built.iter().zip(expected) {
        assert_eq!(target.destinations(), destinations, "{target:?}");
    }
    // No constructor makes it, so it is built by hand: no destination takes the proxy.
    let empty = Target {
        identity: peer("dns.example"),
        destinations: vec![],
    };
    assert_eq!(select(&routes(&["0.0.0.0/0"]), &empty), Ok(proxied()));
    // Nor where a suffix entry holds its identity.
    let empty_under_lan = Target {
        identity: peer("nas.lan"),
        destinations: vec![],
    };
    assert_eq!(select(&routes(&["lan"]), &empty_under_lan), Ok(proxied()));
}

#[test]
fn an_address_other_than_a_mapped_one_keeps_its_scope_and_flow_label() {
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        53,
        5,
        7,
    ));
    let proxy = Proxy::new(ProxyKind::Socks5, scoped).unwrap();
    assert_eq!(proxy.address(), scoped);
    let target = Target::new(peer("fe80::1"), vec![Destination::Address(scoped)]).unwrap();
    assert_eq!(target.destinations(), [Destination::Address(scoped)]);
    let link = socket("[fe80::1%7]:53");
    assert_ne!(link, socket("[fe80::1]:53"));
    assert_eq!(
        of_entry("[fe80::1%7]:53").destinations(),
        [Destination::Address(link)]
    );
    // The control: a mapped address still takes its IPv4 form.
    let mapped = Target::new(
        peer("dns.example"),
        vec![Destination::Address(socket("[::ffff:192.0.2.1]:53"))],
    )
    .unwrap();
    assert_eq!(
        mapped.destinations(),
        [Destination::Address(socket("192.0.2.1:53"))]
    );
}

#[test]
fn the_refusal_of_a_split_says_the_way_out_of_its_cause() {
    let by_list = routes(&["192.0.2.0/24"]);
    let cases = [
        (
            &by_list,
            "tls://dns.example (192.0.2.1, 198.51.100.1, 127.0.0.1)",
            "dns.example splits between two routes: 127.0.0.1:853 is on this machine and stays \
             direct, and 198.51.100.1:853 takes the proxy. An address of this machine always \
             stays direct, so remove it from the entry, or put the other addresses in \
             outbound_proxy_bypass",
        ),
        (
            &by_list,
            "tls://192.0.2.1 (192.0.2.1, 198.51.100.1)",
            "192.0.2.1 splits between two routes: 192.0.2.1:853 goes direct by \
             outbound_proxy_bypass, and 198.51.100.1:853 takes the proxy. One target takes one \
             route, so put all of its addresses in outbound_proxy_bypass, or none of them",
        ),
        (
            &by_list,
            "tls://dns.example (192.0.2.1, 198.51.100.1)",
            "dns.example splits between two routes: 192.0.2.1:853 goes direct by \
             outbound_proxy_bypass, and 198.51.100.1:853 takes the proxy. One target takes one \
             route, so put the name in outbound_proxy_bypass, or all of its addresses, or none \
             of them",
        ),
    ];
    for (routes, entry, message) in cases {
        let problem = select(routes, &of_entry(entry)).unwrap_err();
        assert_eq!(problem.to_string(), message, "{entry}");
    }
}

#[test]
fn a_wildcard_destination_is_this_machine() {
    let none = routes(&[]);
    for address in ["0.0.0.0:80", "[::]:80", "[::ffff:0.0.0.0]:80"] {
        let target = Target::new(
            peer("dns.example"),
            vec![Destination::Address(socket(address))],
        )
        .unwrap();
        assert_eq!(select(&none, &target), Ok(Route::Direct), "{address}");
    }
    // The control: with another address beside it, the target splits.
    let mixed = Target::new(
        peer("dns.example"),
        vec![
            Destination::Address(socket("0.0.0.0:80")),
            Destination::Address(socket("198.51.100.1:80")),
        ],
    )
    .unwrap();
    assert_eq!(
        select(&none, &mixed),
        Err(RouteProblem::Split {
            identity: peer("dns.example"),
            direct: Destination::Address(socket("0.0.0.0:80")),
            proxied: Destination::Address(socket("198.51.100.1:80")),
        })
    );
}

/// A `tcp://` entry is its address, as a plain entry is: its identity and its one destination.
#[test]
fn a_tcp_entry_is_its_address() {
    let target = of_entry("tcp://192.0.2.1:5353");
    assert_eq!(target, of_entry("192.0.2.1:5353"));
    assert_eq!(
        target.identity(),
        &PeerName::Address("192.0.2.1".parse().unwrap())
    );
    assert_eq!(
        target.destinations(),
        [Destination::Address("192.0.2.1:5353".parse().unwrap())]
    );
}

/// The check of the wire of each kind, the empty password of each included, with the words of
/// each misfit. The store's own rule is `NodeSecret::check`, which this does not repeat.
/// Break: count characters in place of bytes, refuse an empty password for HTTP, or test only the
/// controls of ASCII.
#[test]
fn each_kind_carries_its_own_passwords() {
    let carries = |kind: ProxyKind, text: &str| kind.carries_password(&Secret::new(text));
    assert_eq!(
        carries(ProxyKind::Socks5, ""),
        Err(PasswordMisfit::Socks5Empty)
    );
    assert_eq!(carries(ProxyKind::Http, ""), Ok(()));
    assert_eq!(carries(ProxyKind::Socks5, "a"), Ok(()));
    assert_eq!(carries(ProxyKind::Socks5, &"a".repeat(255)), Ok(()));
    assert_eq!(
        carries(ProxyKind::Socks5, &"a".repeat(256)),
        Err(PasswordMisfit::Socks5TooLong)
    );
    // 128 characters of two bytes: 256 bytes, though only 128 characters.
    assert_eq!(
        carries(ProxyKind::Socks5, &"é".repeat(128)),
        Err(PasswordMisfit::Socks5TooLong)
    );
    // SOCKS5 carries bytes, so a control character is no misfit there.
    assert_eq!(carries(ProxyKind::Socks5, "pass\tword"), Ok(()));
    assert_eq!(carries(ProxyKind::Http, &"a".repeat(1024)), Ok(()));
    assert_eq!(carries(ProxyKind::Http, &"é".repeat(512)), Ok(()));
    for control in ["pass\tword", "pass\u{7f}word", "pass\u{85}word", "\u{1b}"] {
        assert_eq!(
            carries(ProxyKind::Http, control),
            Err(PasswordMisfit::BasicControl),
            "{control:?}"
        );
    }
    let words = [
        (
            PasswordMisfit::Socks5Empty,
            "the password is empty, and SOCKS5 carries 1 to 255 bytes",
        ),
        (
            PasswordMisfit::Socks5TooLong,
            "the password is longer than SOCKS5 carries, which is 255 bytes",
        ),
        (
            PasswordMisfit::BasicControl,
            "the password holds a character that Basic does not carry",
        ),
    ];
    for (misfit, text) in words {
        assert_eq!(misfit.to_string(), text);
        assert_eq!(crate::Refusal::Proxy(misfit).to_string(), text);
    }
}

/// The user of each kind, counted in bytes, with the rules of Basic for HTTP alone. Task 13 planned
/// these cases. Break: count characters in place of bytes, take an empty user, test only the
/// controls of ASCII, or refuse a colon for SOCKS5.
#[test]
fn each_kind_carries_its_own_users() {
    for kind in [ProxyKind::Http, ProxyKind::Socks5] {
        assert_eq!(kind.carries_user(""), Err(UserMisfit::Empty), "{kind:?}");
        assert_eq!(kind.carries_user("a"), Ok(()), "{kind:?}");
        assert_eq!(kind.carries_user(&"a".repeat(255)), Ok(()), "{kind:?}");
        assert_eq!(
            kind.carries_user(&"a".repeat(256)),
            Err(UserMisfit::TooLong),
            "{kind:?}"
        );
        // 128 characters of two bytes: 256 bytes, though only 128 characters. 127 of them and an
        // `a` are 255 bytes, which fit.
        assert_eq!(
            kind.carries_user(&"é".repeat(128)),
            Err(UserMisfit::TooLong),
            "{kind:?}"
        );
        assert_eq!(
            kind.carries_user(&format!("{}a", "é".repeat(127))),
            Ok(()),
            "{kind:?}"
        );
    }
    assert_eq!(
        ProxyKind::Http.carries_user("us:er"),
        Err(UserMisfit::BasicColon)
    );
    assert_eq!(ProxyKind::Socks5.carries_user("us:er"), Ok(()));
    for control in ["us\ter", "us\u{7f}er", "us\u{85}er"] {
        assert_eq!(
            ProxyKind::Http.carries_user(control),
            Err(UserMisfit::BasicControl),
            "{control:?}"
        );
        assert_eq!(
            ProxyKind::Socks5.carries_user(control),
            Ok(()),
            "{control:?}"
        );
    }
    // The bounds that both kinds share, for a user with no proxy.
    assert_eq!(user_bounds(""), Err(UserMisfit::Empty));
    assert_eq!(user_bounds("us:er\t"), Ok(()));
    assert_eq!(user_bounds(&"é".repeat(128)), Err(UserMisfit::TooLong));
    let words = [
        (
            UserMisfit::Empty,
            "the user is empty, and a proxy takes 1 to 255 bytes",
        ),
        (
            UserMisfit::TooLong,
            "the user is longer than a proxy takes, which is 255 bytes",
        ),
        (
            UserMisfit::BasicColon,
            "the user holds a colon, which Basic reads as the end of the user",
        ),
        (
            UserMisfit::BasicControl,
            "the user holds a character that Basic does not carry",
        ),
    ];
    for (misfit, text) in words {
        assert_eq!(misfit.to_string(), text);
    }
}

/// The value of `outbound_proxy` is a scheme, an IP address and a port, and nothing else. No
/// refusal holds a byte of the user, the password or the path that the value holds: each is a
/// marker that the words of no refusal contain. Break: give a port by default, read a name, drop
/// the check of `@`, or put the value in a refusal.
#[test]
fn a_proxy_is_a_scheme_an_address_and_a_port() {
    let read = |text: &str| Proxy::parse(text);
    assert_eq!(
        read("socks5://127.0.0.1:9050"),
        Ok(proxy_at(ProxyKind::Socks5, "127.0.0.1:9050"))
    );
    assert_eq!(
        read("http://[2001:db8::1]:3128"),
        Ok(proxy_at(ProxyKind::Http, "[2001:db8::1]:3128"))
    );
    assert_eq!(
        read("http://[::ffff:192.0.2.1]:3128"),
        Ok(proxy_at(ProxyKind::Http, "192.0.2.1:3128"))
    );
    let refused = [
        ("127.0.0.1:9050", ProxyProblem::NoScheme),
        ("", ProxyProblem::NoScheme),
        ("HTTP://192.0.2.1:3128", ProxyProblem::Scheme),
        ("https://192.0.2.1:3128", ProxyProblem::Scheme),
        ("socks4://192.0.2.1:1080", ProxyProblem::Scheme),
        (
            "http://USERMARK:PASSMARK@192.0.2.1:3128",
            ProxyProblem::UserPart,
        ),
        ("socks5://USERMARK@127.0.0.1:9050", ProxyProblem::UserPart),
        ("http://192.0.2.1:3128/PATHMARK", ProxyProblem::Path),
        ("http://192.0.2.1:3128/", ProxyProblem::Path),
        ("http://192.0.2.1:3128?PATHMARK", ProxyProblem::Path),
        ("http://192.0.2.1:3128#PATHMARK", ProxyProblem::Path),
        ("socks5://127.0.0.1", ProxyProblem::NoPort),
        ("socks5://[::1]", ProxyProblem::NoPort),
        ("socks5://::1", ProxyProblem::NoPort),
        ("socks5://127.0.0.1:0", ProxyProblem::Port),
        ("socks5://127.0.0.1:65536", ProxyProblem::Port),
        ("socks5://127.0.0.1:port", ProxyProblem::Port),
        ("socks5://[::1]:", ProxyProblem::Port),
        ("http://proxy.lan:3128", ProxyProblem::Name),
        ("http://proxy.lan", ProxyProblem::Name),
        ("http://", ProxyProblem::Name),
        ("socks5://0.0.0.0:9050", ProxyProblem::Wildcard),
        ("socks5://[::]:9050", ProxyProblem::Wildcard),
    ];
    for (text, problem) in refused {
        assert_eq!(read(text), Err(problem), "{text:?}");
        let shown = format!("{problem} {problem:?}");
        for marker in ["USERMARK", "PASSMARK", "PATHMARK", "proxy.lan"] {
            assert!(!shown.contains(marker), "{text:?}: {shown}");
        }
    }
}

fn proxy_at(kind: ProxyKind, address: &str) -> Proxy {
    Proxy::new(kind, socket(address)).unwrap()
}

/// Property: the form of a proxy reads back to the same proxy, for drawn addresses of each family
/// and each port. Break: write the IPv6 form without brackets, or drop the port in the display.
#[test]
fn the_form_of_a_proxy_reads_back_to_itself() {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    for _ in 0..2000 {
        let kind = match draws.chance() {
            true => ProxyKind::Http,
            false => ProxyKind::Socks5,
        };
        let address = match draws.chance() {
            true => IpAddr::V4(Ipv4Addr::from(draws.next() as u32)),
            false => IpAddr::V6(Ipv6Addr::from(
                (u128::from(draws.next()) << 64) | u128::from(draws.next()),
            )),
        };
        let port = 1 + draws.below(65535) as u16;
        let Some(proxy) = Proxy::new(kind, SocketAddr::new(address, port)) else {
            continue;
        };
        assert_eq!(Proxy::parse(&proxy.to_string()), Ok(proxy), "{proxy}");
    }
}

/// The words of `outbound_proxy_for` read to their kinds, in lower case alone. Break: read a word
/// in any case, or let two kinds share a word.
#[test]
fn each_kind_of_request_has_one_word() {
    for (kind, word) in RequestKind::ALL.into_iter().zip(RequestKind::WORDS) {
        assert_eq!(kind.word(), word);
        assert_eq!(RequestKind::parse(word), Some(kind));
    }
    for word in ["Acme", "ACME", "forwarder", "", "dns"] {
        assert_eq!(RequestKind::parse(word), None, "{word:?}");
    }
}

/// The target of the text of a named entry is the target of the entry that `parse_by_proxy`
/// makes of it, so the route can be selected before the entry is made. An address where the name
/// goes keeps the refusal of no list. Break: give the port of the text alone, or take an address.
#[test]
fn the_target_of_a_named_text_is_that_of_its_entry() {
    for text in [
        "tls://dns.example",
        "tls://DNS.Example.:8853",
        "https://dns.example/dns-query",
        "h3://dns.example:8443/dns-query",
        "quic://resolver.onion",
    ] {
        let entry = Forwarder::parse_by_proxy(text).unwrap();
        assert_eq!(
            Target::of_named(text),
            Ok(Target::forwarder(&entry)),
            "{text}"
        );
    }
    // The port is read, not checked: a route is selected for it before the entry is made.
    assert_eq!(
        Target::of_named("tls://dns.example:53"),
        Ok(of_host("dns.example", 53))
    );
    for text in ["tls://192.0.2.1", "tls://[2001:db8::1]:853", "dns.example"] {
        assert_eq!(
            Target::of_named(text),
            Err(ForwarderError::NoAddressList),
            "{text}"
        );
    }
    // The path is not read: it is checked where the entry is made, on a SOCKS5 route alone
    // (review PS-Y-001).
    assert_eq!(
        Target::of_named("tls://dns.example/path"),
        Ok(of_host("dns.example", 853))
    );
    assert_eq!(
        Target::of_named("https://dns.example"),
        Ok(of_host("dns.example", 443))
    );
    assert_eq!(
        Target::of_named("h3://dns.example:8443/a?b"),
        Ok(of_host("dns.example", 8443))
    );
    assert_eq!(
        Target::of_named("tls://dns.example:port"),
        Err(ForwarderError::BadPort("dns.example:port".into()))
    );
    assert_eq!(Target::of_named("tls:// /x"), Err(ForwarderError::NoName));
}
