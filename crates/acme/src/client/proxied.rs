//! The routes of the requests of the client.
//!
//! Each proxied host is a name under `.invalid`, which the fake proxy maps to the canned authority.
//! Each direct host resolves through the lookup fixture, and each test asserts which names it
//! looked up and which addresses it opened a socket to.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde_json::json;
use tadoru_core::{Proxy, ProxyKind, RequestKind, Secret};

use super::*;
use crate::order::{ChallengeKind, Order, Plan, Step};
use crate::testing::{
    Authority, Canned, FakeProxy, Lookups, Silent, canned, proxied_way, proxy::Act, proxy::routes,
};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The answers of a whole order of one name, with a `badNonce` and its retry: the directory, a
/// nonce, the account, the `badNonce`, the order, the authorization, the challenge, its poll, the
/// order twice, and the certificate, which is at `certificate`.
fn order_answers(authority: &Authority, certificate: &str) -> Vec<Canned> {
    let url = |path: &str| authority.url(path);
    let order_object = |status: &str| {
        json!({
            "status": status,
            "identifiers": [{ "type": "dns", "value": "dns.example.net" }],
            "authorizations": [url("/authz/1")],
            "finalize": url("/order/1/finalize"),
            "certificate": certificate,
        })
    };
    let authorization = |status: &str| {
        json!({
            "status": status,
            "identifier": { "type": "dns", "value": "dns.example.net" },
            "challenges": [{ "type": "http-01", "url": url("/chall/1"), "token": "tok_1" }],
        })
    };
    let mut directory = canned(
        200,
        json!({ "newNonce": url("/nonce"), "newAccount": url("/account"), "newOrder": url("/order") }),
    );
    directory.headers.clear();
    vec![
        directory,
        canned(200, json!(null)),
        canned(200, json!(null)).with("location", &url("/acct/1")),
        canned(
            400,
            json!({ "type": "urn:ietf:params:acme:error:badNonce" }),
        ),
        canned(201, order_object("pending")).with("location", &url("/order/1")),
        canned(200, authorization("pending")),
        canned(200, json!({ "status": "processing" })).with("retry-after", "0"),
        canned(200, authorization("valid")),
        canned(200, order_object("ready")),
        canned(200, order_object("valid")),
        Canned {
            status: 200,
            headers: vec![("replay-nonce", "n-cert".to_owned())],
            body: b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec(),
        },
    ]
}

/// The names that a lookup fixture resolves, and their addresses.
type Table = [(&'static str, IpAddr)];

/// Walk an order of `authority` with `client` to its end: the issue, or the problem.
async fn walk(client: &Client, authority: &Authority) -> Result<(), String> {
    let (account_key, _) = crate::jws::AccountKey::generate().unwrap();
    let (certificate_key, _) = crate::der::CertificateKey::generate().unwrap();
    let plan = Plan {
        directory: authority.url("/dir"),
        names: vec!["dns.example.net".to_owned()],
        contact: Vec::new(),
        challenge: ChallengeKind::Http01,
        replaces: None,
        dns01_skip: Vec::new(),
    };
    let mut order = Order::new(plan, &account_key, &certificate_key);
    let mut step = order.start();
    loop {
        let request = match step {
            Step::Send(request) => request,
            Step::Wait { then, .. } | Step::Respond { then, .. } => then,
            Step::Publish { .. } => panic!("an HTTP-01 order publishes no record"),
            Step::Issued(_) => return Ok(()),
            Step::Failed(problem) => return Err(problem.to_string()),
        };
        let answer = client
            .send(&request)
            .await
            .map_err(|error| error.to_string())?;
        step = order.step(&answer);
    }
}

fn get(url: &str) -> Request {
    Request {
        method: Method::Get,
        url: url.to_owned(),
        body: None,
    }
}

/// A whole order through each kind of proxy: each request of it is a tunnel to its host as a name.
/// This machine looks up nothing, and opens no socket but the one to the proxy. Break: select with
/// the kind `blocklists`, which these routes leave direct.
#[tokio::test]
async fn an_order_goes_through_each_kind_of_proxy() {
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        *authority.answers.lock().unwrap() = order_answers(&authority, &authority.url("/cert/1"));
        let proxy = FakeProxy::to(kind, &authority, &["ca.invalid"]).await;
        let lookups = Lookups::new(&[]);
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        walk(&client, &authority).await.unwrap();

        let walked: Vec<String> = authority
            .seen()
            .iter()
            .map(|seen| format!("{} {}", seen.method, seen.path))
            .collect();
        assert_eq!(
            walked,
            [
                "GET /dir",
                "HEAD /nonce",
                "POST /account",
                "POST /order",
                "POST /order",
                "POST /authz/1",
                "POST /chall/1",
                "POST /authz/1",
                "POST /order/1",
                "POST /order/1/finalize",
                "POST /cert/1",
            ],
            "{kind:?}"
        );
        let host = format!("ca.invalid:{}", authority.port());
        assert_eq!(proxy.tunnels(), vec![host; 11], "{kind:?}");
        assert!(
            lookups.asked().is_empty(),
            "{kind:?}: {:?}",
            lookups.asked()
        );
        assert_eq!(lookups.opened(), vec![proxy.address(); 11], "{kind:?}");
    }
}

/// Each URL takes the route of its own host. A directory on a host of the bypass list goes
/// direct, and the certificate on another host goes through the proxy. The reverse holds too, and
/// a certificate on `localhost` goes direct under a proxied directory, by the loopback rule. Break:
/// select once, on the host of the directory, for the whole order.
#[tokio::test]
async fn each_url_takes_the_route_of_its_own_host() {
    let cases: [(&str, &str, &Table); 3] = [
        ("ca.lan", "cert.invalid", &[("ca.lan", LOOPBACK)]),
        ("ca.invalid", "ca.lan", &[("ca.lan", LOOPBACK)]),
        ("ca.invalid", "localhost", &[("localhost", LOOPBACK)]),
    ];
    for (directory, certificate, table) in cases {
        let authority = Authority::named(directory, Vec::new()).await;
        let at = authority.url_on(certificate, "/cert/1");
        *authority.answers.lock().unwrap() = order_answers(&authority, &at);
        let proxy = FakeProxy::to(
            ProxyKind::Socks5,
            &authority,
            &["ca.invalid", "cert.invalid"],
        )
        .await;
        let lookups = Lookups::new(table);
        let client = authority.client_through(proxied_way(&proxy, &["lan"]), &lookups);
        walk(&client, &authority).await.unwrap();

        let direct = SocketAddr::new(LOOPBACK, authority.port());
        let proxied = |host: &str| !host.ends_with("lan") && host != "localhost";
        let (tunnels, asked, opened) = match (proxied(directory), proxied(certificate)) {
            (false, true) => (
                vec![format!("{certificate}:{}", authority.port())],
                vec![directory.to_owned(); 10],
                [vec![direct; 10], vec![proxy.address()]].concat(),
            ),
            (true, false) => (
                vec![format!("{directory}:{}", authority.port()); 10],
                vec![certificate.to_owned()],
                [vec![proxy.address(); 10], vec![direct]].concat(),
            ),
            _ => unreachable!(),
        };
        assert_eq!(proxy.tunnels(), tunnels, "{directory} {certificate}");
        assert_eq!(lookups.asked(), asked, "{directory} {certificate}");
        assert_eq!(lookups.opened(), opened, "{directory} {certificate}");
    }
}

/// A host under `onion`: refused before any lookup and any socket where its route is direct, in
/// each form, and where it is an HTTP proxy. A SOCKS5 proxy gets it as a name. A host that does not
/// read is refused where the proxy covers ACME, and looked up where nothing does.
#[tokio::test]
async fn a_name_under_onion_and_a_host_that_does_not_read() {
    let authority = Authority::start(Vec::new()).await;
    let socks = FakeProxy::start(ProxyKind::Socks5, &[]).await;
    let http = FakeProxy::start(ProxyKind::Http, &[]).await;
    for (way, url) in [
        (Way::direct(), "https://ca.onion/dir"),
        (Way::direct(), "https://CA.Onion./dir"),
        (Way::direct(), "https://a_b.onion/dir"),
        (proxied_way(&http, &[]), "https://ca.onion/dir"),
        (
            proxied_way(&socks, &["onion.example"]),
            "https://ca_1.invalid/dir",
        ),
    ] {
        let lookups = Lookups::new(&[]);
        let refused = authority
            .client_through(way, &lookups)
            .send(&get(url))
            .await;
        let Err(ClientError::Route(said)) = &refused else {
            panic!("{url}: {refused:?}");
        };
        assert!(
            said.contains("onion") || said.contains("does not read"),
            "{said}"
        );
        assert!(lookups.asked().is_empty(), "{url}");
        assert!(lookups.opened().is_empty(), "{url}");
        assert!(refused.unwrap_err().never_sent());
    }

    let lookups = Lookups::new(&[]);
    let sent = authority
        .client_through(proxied_way(&socks, &[]), &lookups)
        .send(&get("https://ca.onion/dir"))
        .await;
    assert!(matches!(sent, Err(ClientError::Proxy(_))), "{sent:?}");
    assert_eq!(socks.tunnels(), ["ca.onion:443"]);
    assert!(lookups.asked().is_empty());
    assert!(http.tunnels().is_empty());

    let lookups = Lookups::new(&[]);
    let sent = authority
        .client_through(Way::direct(), &lookups)
        .send(&get("https://ca_1.invalid/dir"))
        .await;
    assert!(matches!(sent, Err(ClientError::Connect { .. })), "{sent:?}");
    assert_eq!(lookups.asked(), ["ca_1.invalid"]);
}

/// The kind `acme` decides: with a proxy that covers the other kinds alone, a request goes direct.
/// `localhost` and `127.0.0.1` go direct under a proxy over ACME with no bypass list. New routes
/// reach the next request. Breaks: select with another kind, or read the routes at the start of
/// the client.
#[tokio::test]
async fn the_kind_the_loopback_rule_and_new_routes() {
    let authority = Authority::named("ca.lan", Vec::new()).await;
    let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &["ca.lan"]).await;
    let direct = SocketAddr::new(LOOPBACK, authority.port());

    let others = routes(
        &proxy,
        &[
            RequestKind::Blocklists,
            RequestKind::Updates,
            RequestKind::Forwarders,
        ],
        &[],
        None,
    );
    let lookups = Lookups::new(&[("ca.lan", LOOPBACK)]);
    let way = Way::new(others, None);
    let client = authority.client_through(way.clone(), &lookups);
    *authority.answers.lock().unwrap() = vec![canned(200, json!({})), canned(200, json!({}))];
    client.send(&get(&authority.url("/dir"))).await.unwrap();
    assert!(proxy.tunnels().is_empty());
    assert_eq!(lookups.opened(), [direct]);

    way.set_routes(routes(&proxy, &[RequestKind::Acme], &[], None));
    client.send(&get(&authority.url("/dir"))).await.unwrap();
    assert_eq!(proxy.tunnels(), [format!("ca.lan:{}", authority.port())]);
    assert_eq!(lookups.asked(), ["ca.lan"]);
    assert_eq!(lookups.opened(), [direct, proxy.address()]);

    for host in ["localhost", "127.0.0.1"] {
        let lookups = Lookups::new(&[("localhost", LOOPBACK)]);
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        *authority.answers.lock().unwrap() = vec![canned(200, json!({}))];
        // The certificate names no address, so the handshake with `127.0.0.1` fails after the
        // direct connection, which is what this asks.
        let _ = client.send(&get(&authority.url_on(host, "/dir"))).await;
        assert_eq!(lookups.opened(), [direct], "{host}");
    }
    assert_eq!(proxy.tunnels().len(), 1, "loopback went through the proxy");
}

/// The client follows no redirect. A nonce with a 301, a `Replay-Nonce` and a `Location` moves the
/// order on, as the machine reads it today, and a 301 at the new order fails it. Neither contacts
/// the host of the `Location`, through the proxy or direct.
#[tokio::test]
async fn a_location_is_never_followed() {
    for (at, ends) in [(1, true), (4, false)] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        let mut answers = order_answers(&authority, &authority.url("/cert/1"));
        let elsewhere = authority.url_on("other.invalid", "/moved");
        answers[at] = canned(301, json!(null)).with("location", &elsewhere);
        *authority.answers.lock().unwrap() = answers;
        let proxy = FakeProxy::to(
            ProxyKind::Socks5,
            &authority,
            &["ca.invalid", "other.invalid"],
        )
        .await;
        let lookups = Lookups::new(&[("other.invalid", LOOPBACK)]);
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        let walked = walk(&client, &authority).await;
        assert_eq!(walked.is_ok(), ends, "{walked:?}");
        assert!(
            proxy
                .tunnels()
                .iter()
                .all(|tunnel| tunnel.starts_with("ca.invalid:")),
            "{:?}",
            proxy.tunnels()
        );
        assert!(lookups.asked().is_empty());
        assert!(authority.seen().iter().all(|seen| seen.path != "/moved"));
    }
}

/// The user and the password of the proxy are in no output: not in the error of a refused login of
/// each kind, of its run, of the way or of the client, plain or in the base64 that Basic sends. The
/// proxy got them, so the test has something to find. A user with no password stored, through
/// SOCKS5, opens no socket at all.
#[tokio::test]
async fn the_credential_is_in_no_output() {
    const BASIC: &str = "TUFSS3VzZXI6TUFSS3Bhc3M=";
    let authority = Authority::named("ca.invalid", Vec::new()).await;
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let proxy = FakeProxy::to(kind, &authority, &["ca.invalid"]).await;
        proxy.act(Act::RefuseLogin);
        let way = Way::new(
            routes(&proxy, &[RequestKind::Acme], &[], Some("MARKuser")),
            Some(Credential::Password(Secret::new("MARKpass"))),
        );
        let lookups = Lookups::new(&[]);
        let client = authority.client_through(way.clone(), &lookups);
        let refused = client.send(&get(&authority.url("/dir"))).await.unwrap_err();
        assert!(matches!(refused, ClientError::Proxy(_)), "{refused:?}");
        let run = crate::run::RunError::Client(refused);
        let outputs = [
            run.to_string(),
            format!("{run:?}"),
            format!("{way:?}"),
            format!("{client:?}"),
        ];
        for output in &outputs {
            assert!(!output.contains("MARK"), "{output}");
            assert!(!output.contains(BASIC), "{output}");
        }
        let logins = proxy.logins();
        assert_eq!(logins.len(), 1, "{kind:?}");
        assert!(
            logins[0] == "MARKuser:MARKpass" || logins[0] == format!("Basic {BASIC}"),
            "{logins:?}"
        );
    }

    let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &["ca.invalid"]).await;
    let way = Way::new(
        routes(&proxy, &[RequestKind::Acme], &[], Some("MARKuser")),
        None,
    );
    let lookups = Lookups::new(&[]);
    let refused = authority
        .client_through(way, &lookups)
        .send(&get(&authority.url("/dir")))
        .await;
    let Err(ClientError::Proxy(refusal)) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refusal.problem(), &outbound::Problem::PasswordMissing);
    assert!(lookups.opened().is_empty());
}

/// A proxy that takes the socket and never answers its handshake, and a tunnel to a peer that
/// never answers TLS: each is the timeout of the request, with the proxy, whichever timer ran out.
/// It counts as a request that may have left. Nothing is looked up, and no socket goes elsewhere
/// than to the proxy. Each stall waits for no answer, so the timeout decides alone.
#[tokio::test]
async fn a_stalled_proxy_and_a_stalled_tunnel_time_out_with_the_proxy() {
    let silent = Silent::start().await;
    for (kind, stall) in [
        (ProxyKind::Socks5, true),
        (ProxyKind::Http, true),
        (ProxyKind::Socks5, false),
        (ProxyKind::Http, false),
    ] {
        let proxy = FakeProxy::start(kind, &[]).await;
        let port = silent.address().port();
        proxy.map(&format!("ca.invalid:{port}"), silent.address());
        if stall {
            proxy.act(Act::Stall);
        }
        let lookups = Lookups::new(&[]);
        let client = Client::new(RootCertStore::empty(), "test", proxied_way(&proxy, &[]))
            .with_lookups(&lookups)
            // A stall of the proxy ends at once. Past the tunnel, the handshake with the proxy
            // has 3 seconds to end, so the count of tunnels below does not depend on load.
            .with_timeout(Duration::from_millis(if stall { 300 } else { 3000 }));
        let url = format!("https://ca.invalid:{port}/dir");
        let refused = client.send(&get(&url)).await.unwrap_err();
        let host = tadoru_core::redact::shown(&url);
        assert_eq!(
            refused,
            ClientError::TimedOut {
                host: host.clone(),
                through: Some(proxy.proxy()),
            },
            "{kind:?} {stall}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "{host} did not answer within 30 seconds through the proxy {}",
                proxy.proxy()
            )
        );
        assert!(!refused.never_sent());
        assert!(lookups.asked().is_empty());
        assert_eq!(lookups.opened(), [proxy.address()]);
        assert_eq!(
            proxy.tunnels().len(),
            usize::from(!stall),
            "{kind:?} {stall}"
        );
    }
}

/// The rule of the outbound proxy, for the requests of ACME: where the proxy
/// cannot carry the request, the request fails and no direct socket opens. The fixture knows the
/// host and the authority listens there, so a direct attempt would succeed. The proxy of each
/// kind refuses the host, and an HTTP proxy refuses the login too. Break: fall back to a direct leg
/// after a refusal of the proxy.
#[tokio::test]
async fn a_proxy_that_cannot_carry_the_request_leaves_no_direct_socket() {
    // A SOCKS5 proxy asks for a login only of a client that has a password, so its refusal of the
    // login is not a case here.
    for (kind, login) in [
        (ProxyKind::Socks5, false),
        (ProxyKind::Http, false),
        (ProxyKind::Http, true),
    ] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        let proxy = FakeProxy::to(kind, &authority, &["ca.invalid"]).await;
        if login {
            proxy.act(Act::RefuseLogin);
        } else {
            proxy.refuse("ca.invalid");
        }
        let lookups = Lookups::new(&[("ca.invalid", LOOPBACK)]);
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        let refused = client
            .send(&get(&authority.url("/dir")))
            .await
            .expect_err("the proxy cannot carry it");
        let case = format!("{kind:?} {login}: {refused}");
        assert!(lookups.asked().is_empty(), "{case}: a lookup");
        assert_eq!(lookups.opened(), [proxy.address()], "{case}");
        assert!(authority.seen().is_empty(), "{case}: reached the authority");
    }
}

/// The text of a leg, for the tests of [`leg`]: `direct`, `direct <address>`, `proxy <destination>`
/// or `refused`.
fn shown(leg: Result<Leg, ClientError>) -> String {
    match leg {
        Ok(Leg::Lookup) => String::from("direct"),
        Ok(Leg::Address(address)) => format!("direct {address}"),
        Ok(Leg::Proxied { destination, .. }) => format!("proxy {destination}"),
        Err(_) => String::from("refused"),
    }
}

/// The routes of the tests of [`leg`]: a proxy of `kind` over ACME, with `lan` and `10.0.0.0/8` in
/// the bypass list.
fn sweep_routes(kind: ProxyKind) -> Routes {
    let proxy = Proxy::new(kind, SocketAddr::from(([192, 0, 2, 10], 1080))).unwrap();
    let bypass = ["lan", "10.0.0.0/8"]
        .iter()
        .map(|entry| tadoru_core::Bypass::parse(entry).unwrap())
        .collect();
    Routes::new(Some(proxy), vec![RequestKind::Acme], bypass, None).unwrap()
}

fn on(host: &str, port: u16) -> Target {
    Target {
        host: host.to_owned(),
        port,
        path: String::from("/"),
    }
}

/// The boundaries of the route of a host, each written by hand: case and final dots, a suffix by
/// whole labels, `localhost`, loopback and the wildcard, an IPv4-mapped address, a subnet, `onion`
/// by the kind of the proxy, and hosts that do not read.
#[test]
fn the_route_of_each_kind_of_host() {
    let socks = sweep_routes(ProxyKind::Socks5);
    let http = sweep_routes(ProxyKind::Http);
    for (host, expected) in [
        ("ca.lan", "direct"),
        ("CA.LAN.", "direct"),
        ("lan", "direct"),
        ("plan", "proxy plan:443"),
        ("ca.plan", "proxy ca.plan:443"),
        ("x.lan.example", "proxy x.lan.example:443"),
        ("Ca.Example.", "proxy ca.example:443"),
        ("localhost", "direct"),
        ("a.localhost", "direct"),
        ("localhost.example", "proxy localhost.example:443"),
        ("10.1.2.3", "direct 10.1.2.3:443"),
        ("11.0.0.1", "proxy 11.0.0.1:443"),
        ("127.0.0.1", "direct 127.0.0.1:443"),
        ("0.0.0.0", "direct 0.0.0.0:443"),
        ("192.0.2.1", "proxy 192.0.2.1:443"),
        ("::1", "direct [::1]:443"),
        ("::", "direct [::]:443"),
        ("::ffff:10.0.0.5", "direct 10.0.0.5:443"),
        ("::FFFF:127.0.0.1", "direct 127.0.0.1:443"),
        ("::ffff:192.0.2.1", "proxy 192.0.2.1:443"),
        ("2001:DB8::1", "proxy [2001:db8::1]:443"),
        ("ca.onion", "proxy ca.onion:443"),
        ("ca_1.example", "refused"),
        ("fe80::1%eth0", "refused"),
        ("1.2.3", "refused"),
        ("", "refused"),
    ] {
        assert_eq!(shown(leg(&socks, &on(host, 443))), expected, "{host}");
    }
    assert_eq!(shown(leg(&http, &on("ca.onion", 443))), "refused");
    assert_eq!(
        shown(leg(&http, &on("ca.example", 8443))),
        "proxy ca.example:8443"
    );
    assert_eq!(
        shown(leg(&Routes::direct(), &on("ca.onion", 443))),
        "refused"
    );
    assert_eq!(
        shown(leg(&Routes::direct(), &on("ca_1.example", 443))),
        "direct"
    );
}

/// A generator of the sweep: xorshift, so a seed gives the same hosts on each run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn pick(&mut self, from: &[u8]) -> u8 {
        from[usize::try_from(self.below(from.len() as u64)).unwrap()]
    }
}

/// One host of the sweep and its route, worked out from its class, never from the code of the
/// client.
fn drawn(draws: &mut Draws, port: u16) -> (String, String, String) {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const BROKEN: &[u8] = b"_%@ []!*";
    match draws.below(5) {
        // Labels in any case, under a final label of each class, with or without a final dot.
        0 => {
            let mut labels = Vec::new();
            for _ in 0..draws.below(3) {
                let length = 1 + draws.below(8);
                let mut label: Vec<u8> = (0..length).map(|_| draws.pick(LETTERS)).collect();
                if length > 2 && draws.below(2) == 0 {
                    label[1] = b'-';
                }
                labels.push(String::from_utf8(label).unwrap());
            }
            let last = ["example", "LAN", "plan", "localhost", "onion"]
                [usize::try_from(draws.below(5)).unwrap()];
            labels.push(last.to_owned());
            let lower = labels.join(".").to_ascii_lowercase();
            let host = match draws.below(2) {
                0 => labels.join("."),
                _ => format!("{}.", labels.join(".")),
            };
            let expected = match last {
                "LAN" | "localhost" => String::from("direct"),
                _ => format!("proxy {lower}:{port}"),
            };
            let http = match last {
                "onion" => String::from("refused"),
                _ => expected.clone(),
            };
            (host, expected, http)
        }
        // IPv4, plain or IPv4-mapped in IPv6.
        1 | 2 => {
            let octets = match draws.below(4) {
                0 => [
                    10,
                    draws.next() as u8,
                    draws.next() as u8,
                    draws.next() as u8,
                ],
                1 => [
                    127,
                    draws.next() as u8,
                    draws.next() as u8,
                    draws.next() as u8,
                ],
                2 => [0, 0, 0, 0],
                _ => [
                    11 + (draws.next() % 100) as u8,
                    draws.next() as u8,
                    draws.next() as u8,
                    draws.next() as u8,
                ],
            };
            let four = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
            let host = match draws.below(3) {
                0 => four.clone(),
                1 => format!("::ffff:{four}"),
                _ => format!("::FFFF:{four}"),
            };
            let expected = match octets[0] {
                10 | 127 => format!("direct {four}:{port}"),
                0 => format!("direct {four}:{port}"),
                _ => format!("proxy {four}:{port}"),
            };
            (host, expected.clone(), expected)
        }
        // A documentation address of IPv6.
        3 => {
            let (x, y) = (1 + draws.below(0xffff), 1 + draws.below(0xffff));
            let host = format!("2001:db8:{x:x}::{y:X}");
            let expected = format!("proxy [2001:db8:{x:x}::{y:x}]:{port}");
            (host, expected.clone(), expected)
        }
        // Text with at least one byte that no name and no address holds.
        _ => {
            let length = 1 + draws.below(12);
            let mut host: Vec<u8> = (0..length).map(|_| draws.pick(LETTERS)).collect();
            let at = usize::try_from(draws.below(length)).unwrap();
            host[at] = draws.pick(BROKEN);
            let host = String::from_utf8(host).unwrap();
            (host, String::from("refused"), String::from("refused"))
        }
    }
}

/// The bounded sweep of hosts: each class takes its exact route, through each kind of proxy, and
/// nothing panics. 20 000 hosts by default, and `TADORU_ACME_SWEEP=<count>` runs more. Breaks: let a
/// host that does not read go direct, or drop the IPv4 form of a mapped address.
#[test]
fn a_sweep_of_hosts_takes_exact_routes() {
    let count: u64 = std::env::var("TADORU_ACME_SWEEP")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(20_000);
    let socks = sweep_routes(ProxyKind::Socks5);
    let http = sweep_routes(ProxyKind::Http);
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut kinds = [0u64; 3];
    for _ in 0..count {
        let port = u16::try_from(1 + draws.below(65_535)).unwrap();
        let (host, expected, through_http) = drawn(&mut draws, port);
        let target = on(&host, port);
        let route = shown(leg(&socks, &target));
        assert_eq!(route, expected, "{host} at {port}");
        assert_eq!(shown(leg(&http, &target)), through_http, "{host} at {port}");
        kinds[match route.split(' ').next() {
            Some("direct") => 0,
            Some("proxy") => 1,
            _ => 2,
        }] += 1;
    }
    // Each outcome came up, so the sweep cannot pass by refusing every host.
    assert!(kinds.iter().all(|seen| *seen > count / 20), "{kinds:?}");
}
