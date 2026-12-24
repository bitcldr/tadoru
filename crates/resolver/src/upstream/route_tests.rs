//! The route of each upstream of an entry: [`Upstream::routed`] selects once, on the whole target
//! of the entry, and each address carries the result.

use std::net::SocketAddr;

use rand::{Rng, SeedableRng};
use tadoru_core::{Bypass, Forwarder, Proxy, ProxyKind, RequestKind, Route, Routes, Target};

use super::*;

fn entry(text: &str) -> Forwarder {
    Forwarder::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The entry of `Addresses::ByProxy` of `protocol` for `host`, at the port of the transport, as the
/// cross-file check makes it.
fn named_entry(protocol: tadoru_core::Encryption, host: &str) -> Forwarder {
    let Some(tadoru_core::PeerName::Host(host)) = tadoru_core::PeerName::parse(host) else {
        panic!("{host} is no host name");
    };
    Forwarder::Encrypted(tadoru_core::EncryptedForwarder::by_proxy(protocol, host, None).unwrap())
}

fn dns_query() -> tadoru_core::UrlPath {
    tadoru_core::UrlPath::parse("/dns-query").unwrap()
}

/// Routes through an HTTP proxy for the forwarders.
fn http_proxy() -> Routes {
    Routes::new(
        Some(Proxy::new(ProxyKind::Http, "127.0.0.1:3128".parse().unwrap()).unwrap()),
        vec![RequestKind::Forwarders],
        Vec::new(),
        None,
    )
    .unwrap()
}

fn proxy() -> Proxy {
    Proxy::new(ProxyKind::Socks5, "127.0.0.1:9050".parse().unwrap()).unwrap()
}

/// Routes through the SOCKS5 proxy for the forwarders, with `bypass` and `user`.
fn socks(bypass: &[&str], user: Option<&str>) -> Routes {
    Routes::new(
        Some(proxy()),
        vec![RequestKind::Forwarders],
        bypass
            .iter()
            .map(|text| Bypass::parse(text).unwrap())
            .collect(),
        user.map(str::to_owned),
    )
    .unwrap()
}

fn through(user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: proxy(),
        user: user.map(str::to_owned),
    }
}

/// The route of every address of every upstream of `entry`, in order.
fn routes_of(entry: &Forwarder, routes: &Routes) -> Vec<Route> {
    Upstream::routed(entry, routes)
        .iter()
        .flat_map(|upstream| upstream.addresses().iter().map(|a| a.route().clone()))
        .collect()
}

/// `tls://dns.lan (192.0.2.1, 198.51.100.1)` with `lan` in the bypass list goes direct on both
/// addresses, where a choice for each address alone takes the proxy, because a suffix entry tests
/// the identity alone. Its control, with no bypass entry, takes the proxy on both. Break: select on
/// `Target::host` of each socket in `routed` (the first case gets the proxy).
#[test]
fn each_address_takes_the_route_of_its_whole_entry() {
    let lan = entry("tls://dns.lan (192.0.2.1, 198.51.100.1)");
    assert_eq!(
        routes_of(&lan, &socks(&["lan"], None)),
        [Route::Direct, Route::Direct]
    );
    assert_eq!(
        routes_of(&lan, &socks(&[], None)),
        [through(None), through(None)]
    );
}

/// A mapped address in the bypass list as its IPv4 subnet: the canonical target goes direct, and
/// the peer stays the raw socket that the entry wrote, which is the key of today. Its control,
/// with no bypass entry, takes the proxy with the same raw peer. Break: build the peer from
/// `Target::forwarder`, which writes the IPv4 form.
#[test]
fn a_mapped_address_is_selected_canonical_and_kept_raw() {
    let mapped = entry("tls://dns.test (::ffff:192.0.2.1)");
    let raw: SocketAddr = "[::ffff:192.0.2.1]:853".parse().unwrap();
    for (routes, route) in [
        (socks(&["192.0.2.0/24"], None), Route::Direct),
        (socks(&[], None), through(None)),
    ] {
        let upstreams = Upstream::routed(&mapped, &routes);
        assert_eq!(upstreams.len(), 1);
        let address = &upstreams[0].addresses()[0];
        assert_eq!(address.peer(), &Destination::Address(raw));
        assert_eq!(address.route(), &route);
    }
}

/// Through a proxy a plain entry is one `tcp://` upstream: protocol `Tcp`, label `tcp`, and an
/// address that reuses its pooled connection. Its control, direct, is UDP. A `tcp://` entry keeps
/// its form and carries the route. Break: keep `Udp` for a proxied plain entry.
#[test]
fn a_plain_entry_through_a_proxy_asks_over_tcp_alone() {
    let plain = entry("192.0.2.1");
    let proxied = Upstream::routed(&plain, &socks(&[], None));
    assert_eq!(proxied.len(), 1);
    assert_eq!(proxied[0].protocol(), UpstreamProtocol::Tcp);
    assert_eq!(proxied[0].protocol().label(), "tcp");
    assert!(proxied[0].addresses()[0].reused());
    assert_eq!(proxied[0].addresses()[0].route(), &through(None));

    let direct = Upstream::routed(&plain, &Routes::direct());
    assert_eq!(direct[0].protocol(), UpstreamProtocol::Udp);
    assert!(!direct[0].addresses()[0].reused());
    assert_eq!(direct[0].addresses()[0].route(), &Route::Direct);

    let tcp = Upstream::routed(&entry("tcp://192.0.2.1:5353"), &socks(&[], Some("user")));
    assert_eq!(tcp[0].protocol(), UpstreamProtocol::Tcp);
    assert!(tcp[0].addresses()[0].reused());
    assert_eq!(tcp[0].addresses()[0].route(), &through(Some("user")));
}

/// What `routed` makes no upstream for, each with its control:
///
/// - `quic://` and `h3://` through a proxy, which carries TCP alone; each makes its upstream with
///   no proxy;
/// - a split entry, whose control with no proxy makes its upstreams.
///
/// An onion name with a listed address, whose route is direct, is asked at its address as before,
/// until the check of a revision refuses it. Through a SOCKS5 proxy it takes the proxy.
///
/// Break: keep the upstream of a QUIC entry with its route through the proxy, or make no upstream
/// for a direct onion name.
#[test]
fn an_entry_with_no_route_that_its_transport_takes_makes_no_upstream() {
    for text in [
        "quic://dns.test (192.0.2.1)",
        "h3://dns.test/dns-query (192.0.2.1)",
    ] {
        let quic = entry(text);
        assert!(
            Upstream::routed(&quic, &socks(&[], None)).is_empty(),
            "{text}"
        );
        assert_eq!(
            Upstream::routed(&quic, &Routes::direct()).len(),
            1,
            "{text}"
        );
    }
    let split = entry("tls://dns.test (192.0.2.1, 198.51.100.1)");
    assert!(Upstream::routed(&split, &socks(&["192.0.2.0/24"], None)).is_empty());
    assert_eq!(Upstream::routed(&split, &Routes::direct()).len(), 2);

    let onion = entry("tls://resolver.onion (192.0.2.1)");
    assert_eq!(routes_of(&onion, &Routes::direct()), [Route::Direct]);
    assert_eq!(routes_of(&onion, &socks(&[], None)), [through(None)]);
}

/// An entry of `Addresses::ByProxy` through a SOCKS5 proxy is one upstream with one address, whose
/// peer is its name at the port of its transport, with the name of its certificate, its path and
/// the route of the proxy, with a user or with none. Break: build it from
/// `entry.sockets()`, which gives none.
#[test]
fn a_named_entry_through_socks5_is_one_upstream_with_its_name() {
    for user in [None, Some("user")] {
        for (entry, protocol, port, path) in [
            (
                named_entry(tadoru_core::Encryption::Tls, "dns.proxied.invalid"),
                UpstreamProtocol::Tls,
                853,
                None,
            ),
            (
                named_entry(
                    tadoru_core::Encryption::Https { path: dns_query() },
                    "dns.proxied.invalid",
                ),
                UpstreamProtocol::Https,
                443,
                Some("/dns-query"),
            ),
        ] {
            let upstreams = Upstream::routed(&entry, &socks(&[], user));
            assert_eq!(upstreams.len(), 1, "{entry}");
            assert_eq!(upstreams[0].protocol(), protocol, "{entry}");
            let addresses = upstreams[0].addresses();
            assert_eq!(addresses.len(), 1, "{entry}");
            let address = &addresses[0];
            assert_eq!(
                address.peer(),
                &crate::upstream::named("dns.proxied.invalid", port),
                "{entry}"
            );
            assert_eq!(
                address.peer().to_string(),
                format!("dns.proxied.invalid:{port}")
            );
            assert_eq!(
                address.server_name(),
                Some(&ServerName::try_from("dns.proxied.invalid").unwrap()),
                "{entry}"
            );
            assert_eq!(address.path(), path, "{entry}");
            assert!(!address.reused(), "{entry}");
            assert_eq!(address.route(), &through(user), "{entry}");
        }
    }
}

/// An entry of `Addresses::ByProxy` takes no route but a SOCKS5 proxy. Direct routes, an HTTP
/// proxy, `forwarders` out of the kinds, the name in the bypass list, and a direct onion name each
/// make no upstream, because each needs a lookup of this machine or lets an HTTP proxy resolve the
/// name. QUIC and HTTP/3 of the named form make none through SOCKS5 either, because a proxy carries
/// TCP alone. Break: take an HTTP proxy in `named_peer`.
#[test]
fn a_named_entry_with_no_socks5_route_makes_no_upstream() {
    let tls = named_entry(tadoru_core::Encryption::Tls, "dns.proxied.invalid");
    let blocklists = Routes::new(
        Some(proxy()),
        vec![RequestKind::Blocklists],
        Vec::new(),
        None,
    )
    .unwrap();
    for (routes, case) in [
        (Routes::direct(), "direct"),
        (http_proxy(), "an HTTP proxy"),
        (blocklists, "forwarders out of the kinds"),
        (socks(&["invalid"], None), "the name in the bypass list"),
    ] {
        assert!(Upstream::routed(&tls, &routes).is_empty(), "{case}");
    }
    let onion = named_entry(tadoru_core::Encryption::Tls, "resolver.onion");
    assert!(Upstream::routed(&onion, &Routes::direct()).is_empty());
    assert_eq!(Upstream::routed(&onion, &socks(&[], None)).len(), 1);
    for protocol in [
        tadoru_core::Encryption::Quic,
        tadoru_core::Encryption::Http3 { path: dns_query() },
    ] {
        let entry = named_entry(protocol, "dns.proxied.invalid");
        assert!(
            Upstream::routed(&entry, &socks(&[], None)).is_empty(),
            "{entry}"
        );
        assert!(
            Upstream::routed(&entry, &Routes::direct()).is_empty(),
            "{entry}"
        );
    }
}

/// Every constructor but `routed` makes a direct address, over each protocol, so the walk, the
/// stub zones and NOTIFY never take a proxy.
#[test]
fn every_other_constructor_goes_direct() {
    let socket: SocketAddr = "192.0.2.1:853".parse().unwrap();
    let name = ServerName::try_from("dns.test").unwrap();
    let path = tadoru_core::UrlPath::parse("/dns-query").unwrap();
    let upstreams = [
        Upstream::udp([socket]),
        Upstream::tcp([socket]),
        Upstream::tls(name.clone(), [socket]),
        Upstream::https(name.clone(), path.clone(), [socket]),
        Upstream::quic(name.clone(), [socket]),
        Upstream::http3(name, path, [socket]),
    ]
    .into_iter()
    .chain(Upstream::routed(
        &entry("tls://dns.test (192.0.2.1)"),
        &Routes::direct(),
    ))
    .chain(Upstream::routed(&entry("192.0.2.1"), &Routes::direct()))
    .collect::<Vec<_>>();
    assert_eq!(upstreams.len(), 8);
    for upstream in upstreams {
        assert_eq!(UpstreamAddress::plain(socket).route(), &Route::Direct);
        for address in upstream.addresses() {
            assert_eq!(address.route(), &Route::Direct, "{upstream:?}");
        }
    }
}

/// A real selection on an entry outside loopback that changes its route: under SOCKS5 routes it
/// takes the proxy, and with its network in the bypass list it goes direct. The two upstreams have
/// the same peer, name and path, and two keys of the pool. Break: leave the route
/// out of `Key::of`.
#[test]
fn a_change_of_route_makes_another_key() {
    let dot = entry("tls://dns.test (192.0.2.1)");
    let proxied = Upstream::routed(&dot, &socks(&[], None));
    let direct = Upstream::routed(&dot, &socks(&["192.0.2.0/24"], None));
    let (proxied, direct) = (&proxied[0].addresses()[0], &direct[0].addresses()[0]);
    assert_eq!(proxied.route(), &through(None));
    assert_eq!(direct.route(), &Route::Direct);
    assert_eq!(proxied.peer(), direct.peer());
    let none = crate::ProxyPassword::default();
    let keys = [proxied, direct].map(|address| {
        let way = crate::proxy::Way::of(address, &none);
        crate::connections::Key::of(UpstreamProtocol::Tls, address, &way)
    });
    assert_ne!(keys[0], keys[1]);
    assert_ne!(proxied, direct, "the route is a part of the address");
}

/// One random entry of the sweep: plain, `tcp://`, `tls://`, `https://` or `quic://`, with one to
/// eight addresses of both families, mapped ones too.
fn random_entry(draw: &mut impl Rng) -> String {
    let count = draw.random_range(1..=8);
    let mut sockets = Vec::new();
    while sockets.len() < count {
        let address = match draw.random_range(0..4) {
            0 => format!("192.0.2.{}", draw.random_range(1..=254)),
            1 => format!("198.51.100.{}", draw.random_range(1..=254)),
            2 => format!("::ffff:192.0.2.{}", draw.random_range(1..=254)),
            _ => format!("2001:db8::{:x}", draw.random_range(1..=0xffff_u32)),
        };
        if !sockets.contains(&address) {
            sockets.push(address);
        }
    }
    let name = ["dns.lan", "nas.lan", "dns.test", "resolver.onion"][draw.random_range(0..4)];
    match draw.random_range(0..5) {
        0 => sockets[0].clone(),
        1 => match sockets[0].contains(':') {
            true => format!("tcp://[{}]:53", sockets[0]),
            false => format!("tcp://{}:53", sockets[0]),
        },
        2 => format!("tls://{name} ({})", sockets.join(", ")),
        3 => format!("https://{name}/dns-query ({})", sockets.join(", ")),
        _ => format!("quic://{name} ({})", sockets.join(", ")),
    }
}

/// One random entry of `Addresses::ByProxy`: TLS, HTTPS, QUIC or HTTP/3, at a name of the pool of
/// [`random_entry`] or under `.invalid`, at the port of its transport or another.
fn random_named(draw: &mut impl Rng) -> Forwarder {
    let name = [
        "dns.lan",
        "dns.test",
        "resolver.onion",
        "dns.proxied.invalid",
    ][draw.random_range(0..4)];
    let protocol = match draw.random_range(0..4) {
        0 => tadoru_core::Encryption::Tls,
        1 => tadoru_core::Encryption::Https { path: dns_query() },
        2 => tadoru_core::Encryption::Quic,
        _ => tadoru_core::Encryption::Http3 { path: dns_query() },
    };
    let port = draw.random_bool(0.3).then(|| draw.random_range(1000..2000));
    let Some(tadoru_core::PeerName::Host(host)) = tadoru_core::PeerName::parse(name) else {
        panic!("{name} is no host name");
    };
    Forwarder::Encrypted(tadoru_core::EncryptedForwarder::by_proxy(protocol, host, port).unwrap())
}

/// Random routes: a proxy of either kind or none, `forwarders` in the kinds or not, a user or
/// not, and bypass entries drawn from the names and the networks of the entries.
fn random_routes(draw: &mut impl Rng) -> Routes {
    let kind = [ProxyKind::Socks5, ProxyKind::Http][draw.random_range(0..2)];
    let proxy = draw
        .random_bool(0.8)
        .then(|| Proxy::new(kind, "127.0.0.1:3128".parse().unwrap()).unwrap());
    let kinds = match draw.random_bool(0.8) {
        true => vec![RequestKind::Forwarders],
        false => vec![RequestKind::Blocklists],
    };
    let pool = [
        "lan",
        "test",
        "192.0.2.0/24",
        "198.51.100.0/25",
        "2001:db8::/33",
        "dns.test",
    ];
    let mut bypass = Vec::new();
    for text in pool {
        if draw.random_bool(0.3) {
            bypass.push(Bypass::parse(text).unwrap());
        }
    }
    let user = draw.random_bool(0.5).then(|| String::from("user"));
    Routes::new(proxy, kinds, bypass, user).unwrap()
}

/// The sweep over 2,000 random entries and routes (more with `TADORU_ROUTE_SWEEP=<count>`): each
/// address of `routed` carries the one route that `select` gives the whole target of its entry, and
/// its peer is the raw socket of the entry. Where `select` refuses a split, or the route is a proxy
/// for QUIC, there is no upstream at all. A direct onion name goes direct until the check of a
/// revision refuses it. An entry of `Addresses::ByProxy` is one upstream at its name where `select`
/// gives a SOCKS5 proxy and its transport is TCP, and none on every other route. The sweep counts
/// each outcome, those of the named form apart, and asserts that each one came up, so a sweep that
/// never reaches a case fails. Break: select on the target of each address alone (a suffix entry
/// then sends an address through the proxy where the whole entry goes direct).
#[test]
fn a_sweep_of_entries_takes_the_route_of_each_whole_entry() {
    let count = std::env::var("TADORU_ROUTE_SWEEP")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(2_000_usize);
    let mut draw = rand::rngs::StdRng::seed_from_u64(0x5eed_0675);
    let (mut direct, mut proxied, mut none) = (0, 0, 0);
    let (mut named, mut named_none) = (0, 0);
    for _ in 0..count {
        let (text, entry) = match draw.random_bool(0.2) {
            true => {
                let entry = random_named(&mut draw);
                (entry.to_string(), entry)
            }
            false => {
                let text = random_entry(&mut draw);
                let entry = entry(&text);
                (text, entry)
            }
        };
        let routes = random_routes(&mut draw);
        let upstreams = Upstream::routed(&entry, &routes);
        // A direct onion name is asked at its addresses until the check of a revision refuses it.
        let selected = match routes.select(RequestKind::Forwarders, &Target::forwarder(&entry)) {
            Err(tadoru_core::RouteProblem::OnionDirect(_)) => Ok(Route::Direct),
            selected => selected,
        };
        let quic = text.starts_with("quic://") || text.starts_with("h3://");
        // The named form: one upstream at the name through a SOCKS5 proxy, for TLS and HTTPS
        // alone, and none on every other route.
        if let Forwarder::Encrypted(encrypted) = &entry
            && *encrypted.addresses() == tadoru_core::Addresses::ByProxy
        {
            match selected {
                Ok(Route::Proxy { ref proxy, .. })
                    if proxy.kind() == ProxyKind::Socks5 && !quic =>
                {
                    let route = selected.clone().unwrap();
                    assert_eq!(upstreams.len(), 1, "{text} {routes:?}");
                    let addresses = upstreams[0].addresses();
                    assert_eq!(addresses.len(), 1, "{text}");
                    assert_eq!(
                        addresses[0].peer(),
                        &Destination::of(encrypted.name(), encrypted.port()),
                        "{text}"
                    );
                    assert_eq!(addresses[0].route(), &route, "{text} {routes:?}");
                    named += 1;
                }
                _ => {
                    assert!(upstreams.is_empty(), "{text} {routes:?}");
                    named_none += 1;
                }
            }
            continue;
        }
        match selected {
            Ok(Route::Proxy { .. }) if quic => {
                assert!(upstreams.is_empty(), "{text} {routes:?}");
                none += 1;
            }
            Err(_) => {
                assert!(upstreams.is_empty(), "{text} {routes:?}");
                none += 1;
            }
            Ok(route) => {
                match route {
                    Route::Direct => direct += 1,
                    Route::Proxy { .. } => proxied += 1,
                }
                let raw: Vec<Destination> = match &entry {
                    Forwarder::Plain(socket) | Forwarder::Tcp(socket) => {
                        vec![Destination::Address(*socket)]
                    }
                    Forwarder::Encrypted(entry) => {
                        entry.sockets().map(Destination::Address).collect()
                    }
                };
                let addresses: Vec<&UpstreamAddress> = upstreams
                    .iter()
                    .flat_map(|upstream| upstream.addresses())
                    .collect();
                let peers: Vec<Destination> = addresses
                    .iter()
                    .map(|address| address.peer().clone())
                    .collect();
                assert_eq!(peers, raw, "{text}");
                for address in addresses {
                    assert_eq!(address.route(), &route, "{text} {routes:?}");
                }
            }
        }
    }
    assert!(
        direct > 0 && proxied > 0 && none > 0 && named > 0 && named_none > 0,
        "{direct} {proxied} {none} {named} {named_none}"
    );
}

/// The error line of an entry that makes no upstream shows its scheme, its host and a port of its own,
/// and not its path, which can hold a token of the provider. An IPv6 host is in brackets. Breaks: the
/// whole entry in one of the four lines, an IPv6 host without its brackets.
#[tokio::test]
async fn the_line_of_an_entry_with_no_route_shows_no_path() {
    let path = tadoru_core::UrlPath::parse("/marker-token").unwrap();
    let named = named_entry(
        tadoru_core::Encryption::Https { path },
        "dns.proxied.invalid",
    );
    for (entry, routes, shown, words) in [
        (
            entry("https://dns.test/marker-token (192.0.2.1, 198.51.100.1)"),
            socks(&["192.0.2.0/24"], None),
            "entry=\"https://dns.test\"",
            "has no route",
        ),
        (
            entry("h3://dns.test/marker-token (192.0.2.1)"),
            socks(&[], None),
            "entry=\"h3://dns.test\"",
            "has a route through a proxy",
        ),
        (
            entry("h3://2001:db8::1/marker-token (2001:db8::1)"),
            socks(&[], None),
            "entry=\"h3://[2001:db8::1]\"",
            "has a route through a proxy",
        ),
        (
            entry("h3://[2001:db8::1]:8443/marker-token (2001:db8::1)"),
            socks(&[], None),
            "entry=\"h3://[2001:db8::1]:8443\"",
            "has a route through a proxy",
        ),
        (
            entry("https://dns.0x123/marker-token (192.0.2.1)"),
            Routes::direct(),
            "entry=\"https://dns.0x123\"",
            "is not one TLS can check",
        ),
        (
            named,
            http_proxy(),
            "entry=\"https://dns.proxied.invalid\"",
            "goes through a SOCKS5 proxy alone",
        ),
    ] {
        let log = crate::scripted::logged(tracing::Level::ERROR, async {
            assert!(Upstream::routed(&entry, &routes).is_empty());
        })
        .await;
        assert!(log.contains(shown) && log.contains(words), "{log}");
        assert!(!log.contains("marker-token"), "{log}");
    }
}
