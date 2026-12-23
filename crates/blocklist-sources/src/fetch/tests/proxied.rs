//! The fetch of a list through the routes of a revision. Each proxied host is a name under
//! `.invalid` that a fake proxy maps to its origin. Each direct host resolves through the lookup
//! fixture, which counts each lookup and each socket, so a test can say that no proxied host was
//! looked up here.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use outbound::Credential;
use tadoru_core::{Bypass, Proxy as ProxyAt, ProxyKind, RequestKind, Secret};

use super::fakes::{Act, Lookups, Proxy, Stalling};
use super::*;

pub(super) const USER: &str = "MARKERUSER";
pub(super) const PASSWORD: &str = "MARKERPASS";
/// The base64 of `MARKERUSER:MARKERPASS` and of `MARKERUSER:`, as in the tests of `outbound`.
const ENCODED: [&str; 2] = ["TUFSS0VSVVNFUjpNQVJLRVJQQVNT", "TUFSS0VSVVNFUjo="];
pub(super) const BODY: &[u8] = b"ads.example.com\n";
pub(super) const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The routes of a proxy of `kind` at `proxy`, for `kinds`, with `bypass` and `user`.
fn routes(
    kind: ProxyKind,
    proxy: SocketAddr,
    kinds: &[RequestKind],
    bypass: &[&str],
    user: Option<&str>,
) -> Routes {
    Routes::new(
        ProxyAt::new(kind, proxy),
        kinds.to_vec(),
        bypass
            .iter()
            .map(|entry| Bypass::parse(entry).unwrap())
            .collect(),
        user.map(String::from),
    )
    .unwrap()
}

/// The routes of the fake `proxy` for lists, with `bypass`, and the marker as its user.
pub(super) fn through(kind: ProxyKind, proxy: &Proxy, bypass: &[&str]) -> Routes {
    routes(
        kind,
        proxy.address(),
        &[RequestKind::Blocklists],
        bypass,
        Some(USER),
    )
}

pub(super) fn password() -> Password {
    Password::new(Some(Credential::Password(Secret::new(PASSWORD))))
}

fn asking(url: String) -> Asking {
    Asking {
        url,
        etag: None,
        modified: None,
        limit: 1024 * 1024,
        timeout: Duration::from_secs(10),
        // The origins listen on loopback, which the first host of a `private` source reaches. A
        // redirect to another host still reaches a public address alone.
        private: true,
    }
}

/// A fetch of `url` by `fetcher` on `way`, within [`fakes::BOUND`].
async fn fetched(fetcher: &Fetcher, url: String, way: &Way) -> Result<Fetched, Problem> {
    tokio::time::timeout(super::fakes::BOUND, fetcher.fetch(&asking(url), way))
        .await
        .expect("the fetch did not end")
}

/// The text holds no byte of the credential: neither marker, nor the base64 of Basic.
fn clean(text: &str) {
    for marker in [USER, PASSWORD, ENCODED[0], ENCODED[1]] {
        assert!(!text.contains(marker), "{marker} in {text}");
    }
}

/// The headers that the origin was sent, in one text.
fn sent_to(origin: &Origin) -> String {
    format!("{:?}", origin.requests())
}

/// A list arrives through each kind of fake proxy, with a user and a password. The proxy is sent
/// the name and the port, and the login, and this machine looks up nothing. The origin is sent no
/// header of the proxy. Break: send a name direct, or look the name up before the proxy.
#[tokio::test]
async fn a_list_arrives_through_each_kind_of_proxy() {
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let origin = Origin::start_named("list.invalid", vec![Canned::ok(BODY)]).await;
        let map = [("list.invalid", origin.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await,
            ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
        };
        let fixture = Lookups::new(&[]);
        let way = Way::new(through(kind, &proxy, &[]), password());
        let url = origin.url_at("list.invalid", "/l.txt");

        let got = fetched(&origin.strict().with_net(fixture.net()), url.clone(), &way)
            .await
            .expect("a body");
        let Fetched::Body { bytes, from, .. } = got else {
            panic!("{got:?}");
        };
        assert_eq!(bytes, BODY);
        assert_eq!(from, url);

        let sent = proxy.sent();
        let authority = format!("list.invalid:{}", origin.port());
        assert_eq!(sent.connects, std::slice::from_ref(&authority));
        match kind {
            ProxyKind::Socks5 => assert_eq!(
                sent.logins,
                [(USER.as_bytes().to_vec(), PASSWORD.as_bytes().to_vec())]
            ),
            ProxyKind::Http => {
                let head = &sent.heads[0];
                assert!(head.starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n")));
                assert!(head.contains(&format!("Host: {authority}\r\n")), "{head}");
                assert!(
                    head.contains(&format!("Proxy-Authorization: Basic {}\r\n", ENCODED[0])),
                    "{head}"
                );
            }
        }
        assert_eq!(
            fixture.asked(),
            Vec::<String>::new(),
            "a lookup of a proxied host"
        );
        assert_eq!(fixture.opened(), [proxy.address()]);
        let headers = sent_to(&origin).to_ascii_lowercase();
        assert!(!headers.contains("proxy-authorization"), "{headers}");
        clean(&sent_to(&origin));
    }
}

/// The control of the assertions above: a direct hop asks the fixture, and opens its socket
/// through it. So "the fixture was never asked" can fail.
#[tokio::test]
async fn a_direct_hop_asks_the_fixture() {
    let origin = Origin::start_named("lists.lan", vec![Canned::ok(BODY)]).await;
    let fixture = Lookups::new(&[("lists.lan", LOOPBACK)]);
    let got = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("lists.lan", "/l"),
        &Way::direct(),
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    assert_eq!(fixture.asked(), ["lists.lan"]);
    assert_eq!(fixture.opened(), [origin.address()]);
}

/// A first host of the bypass list, and a redirect to a host that takes the proxy: refused before
/// anything connects, and the status names the redirect, the proxy and the rule. Break: follow a
/// proxied redirect to another host.
#[tokio::test]
async fn a_redirect_from_a_bypass_host_into_the_proxy_is_refused() {
    let origin = Origin::start_for(&["lists.lan", "mirror.invalid"], vec![]).await;
    origin.then(Canned::status(302).with("location", &origin.url_at("mirror.invalid", "/l")));
    let proxy = Proxy::socks5(&[], Act::Tunnel, Some((USER, PASSWORD))).await;
    let fixture = Lookups::new(&[("lists.lan", LOOPBACK)]);
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &["lan"]), password());

    let said = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("lists.lan", "/l"),
        &way,
    )
    .await
    .expect_err("a redirect through the proxy to another host")
    .to_string();
    assert!(
        said.contains("the fetch was redirected to https://mirror.invalid:"),
        "{said}"
    );
    assert!(
        said.contains(&format!("through the proxy socks5://{}", proxy.address())),
        "{said}"
    );
    assert!(said.contains("stays on the host and the port"), "{said}");
    clean(&said);
    assert_eq!(proxy.sent().accepted, 0, "the proxy was reached");
    assert_eq!(origin.requests().len(), 1);
    assert_eq!(fixture.asked(), ["lists.lan"]);
    assert_eq!(fixture.opened(), [origin.address()]);
}

/// A first host through the proxy, and a redirect to a host of the bypass list: the rule of today,
/// a lookup here and a public address. With the strict fetcher the loopback answer is refused.
/// With the fetcher that follows any address the body arrives. The proxied host is never looked
/// up. Break: send the bypass host through the proxy, or skip the public rule.
#[tokio::test]
async fn a_redirect_from_the_proxy_to_a_bypass_host_keeps_the_public_rule() {
    for strict in [true, false] {
        let origin = Origin::start_for(&["list.invalid", "mirror.lan"], vec![]).await;
        origin.then(Canned::status(302).with("location", &origin.url_at("mirror.lan", "/l")));
        origin.then(Canned::ok(BODY));
        let map = [("list.invalid", origin.address())];
        let proxy = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
        let fixture = Lookups::new(&[("mirror.lan", LOOPBACK)]);
        let way = Way::new(through(ProxyKind::Socks5, &proxy, &["lan"]), password());
        let fetcher = match strict {
            true => origin.strict(),
            false => origin.fetcher(),
        }
        .with_net(fixture.net());

        let got = fetched(&fetcher, origin.url_at("list.invalid", "/l"), &way).await;
        match strict {
            true => {
                let said = got.expect_err("loopback is not public").to_string();
                assert!(said.contains("reaches a public address alone"), "{said}");
                clean(&said);
                assert_eq!(fixture.opened(), [proxy.address()]);
            }
            false => {
                assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
                assert_eq!(fixture.opened(), [proxy.address(), origin.address()]);
            }
        }
        assert_eq!(fixture.asked(), ["mirror.lan"]);
        assert_eq!(
            proxy.sent().connects,
            [format!("list.invalid:{}", origin.port())]
        );
    }
}

/// A redirect on the same host and port through the proxy is followed, under its own route. On the
/// same host and another port it is refused. Break: refuse every proxied redirect, or compare the
/// host alone.
#[tokio::test]
async fn a_redirect_on_the_same_host_through_the_proxy_is_followed() {
    let origin = Origin::start_named(
        "list.invalid",
        vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(BODY),
        ],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
    let fixture = Lookups::new(&[]);
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
    let got = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("list.invalid", "/l"),
        &way,
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    let authority = format!("list.invalid:{}", origin.port());
    assert_eq!(proxy.sent().connects, [authority.clone(), authority]);
    assert!(fixture.asked().is_empty());

    // The same host, another port: the port of the redirect comes from this origin, so it cannot
    // be the port that the origin listens on.
    let origin = Origin::start_named("list.invalid", vec![]).await;
    let other = format!("https://list.invalid:{}/l", origin.port().wrapping_add(1));
    origin.then(Canned::status(302).with("location", &other));
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
    let said = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("list.invalid", "/l"),
        &way,
    )
    .await
    .expect_err("another port through the proxy")
    .to_string();
    assert!(said.contains("stays on the host and the port"), "{said}");
    assert_eq!(proxy.sent().connects.len(), 1);
}

/// A clear of the password between two hops of one fetch reaches the second hop: it is refused
/// before any socket, and the proxy never sees a second login. Break: read the
/// password once per fetch.
#[tokio::test]
async fn a_clear_of_the_password_between_two_hops_reaches_the_next_one() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = Origin::start_named(
        "list.invalid",
        vec![
            Canned::status(302)
                .with("location", "/moved.txt")
                .after(&gate),
            Canned::ok(BODY),
        ],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
    let fixture = Lookups::new(&[]);
    let password = password();
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password.clone());
    let fetcher = origin.strict().with_net(fixture.net());
    let url = origin.url_at("list.invalid", "/l");
    let running = tokio::spawn(async move { fetched(&fetcher, url, &way).await });

    tokio::time::timeout(super::fakes::BOUND, origin.arrivals(1))
        .await
        .expect("the first hop did not arrive");
    password.set(None);
    gate.add_permits(1);
    let said = running
        .await
        .unwrap()
        .expect_err("no password for the second hop")
        .to_string();
    assert!(
        said.contains("the proxy needs a password, and none is set"),
        "{said}"
    );
    clean(&said);
    assert_eq!(proxy.sent().logins.len(), 1);
    assert_eq!(
        fixture.opened(),
        [proxy.address()],
        "a socket for the second hop"
    );
}

/// A proxy whose kinds leave out the lists: the fetch goes direct through the fixture, and the
/// proxy is never reached.
#[tokio::test]
async fn a_proxy_for_other_kinds_leaves_a_list_direct() {
    let origin = Origin::start_named("lists.example", vec![Canned::ok(BODY)]).await;
    let proxy = Proxy::socks5(&[], Act::Tunnel, None).await;
    let fixture = Lookups::new(&[("lists.example", LOOPBACK)]);
    let way = Way::new(
        routes(
            ProxyKind::Socks5,
            proxy.address(),
            &[RequestKind::Acme, RequestKind::Updates],
            &[],
            None,
        ),
        Password::default(),
    );
    let got = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("lists.example", "/l"),
        &way,
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    assert_eq!(fixture.asked(), ["lists.example"]);
    assert_eq!(proxy.sent().accepted, 0);
}

/// A host under `onion` is refused in each form, with no proxy for lists, before any lookup and any
/// socket (RFC 7686). Break: drop the check of a host that `PeerName` does not read.
#[tokio::test]
async fn a_host_under_onion_is_refused_before_any_lookup() {
    let proxy = Proxy::socks5(&[], Act::Tunnel, None).await;
    let ways = [
        Way::direct(),
        Way::new(
            routes(
                ProxyKind::Socks5,
                proxy.address(),
                &[RequestKind::Acme],
                &[],
                None,
            ),
            Password::default(),
        ),
    ];
    for way in &ways {
        for host in [
            "list.onion",
            "LIST.Onion.",
            "_x.onion",
            "_X.ONION",
            "_x.onion.",
            "_x.onion..",
        ] {
            let fixture = Lookups::new(&[]);
            let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
                .with_net(fixture.net());
            let said = fetched(&fetcher, format!("https://{host}/l"), way)
                .await
                .expect_err("a name under onion")
                .to_string();
            assert!(said.contains("under onion"), "{host}: {said}");
            assert!(fixture.asked().is_empty(), "{host}: {:?}", fixture.asked());
            assert!(fixture.opened().is_empty(), "{host}");
        }
    }
    assert_eq!(proxy.sent().accepted, 0);
}

/// A host under `onion` goes to a SOCKS5 proxy as a name, and the list arrives. Through an HTTP
/// proxy it is refused before any socket, because `CONNECT` to it can make the proxy ask the public
/// DNS for it. A host under `onion` that `PeerName` does not read, under a proxy that
/// covers lists, gets the refusal of a host that does not read. Break: let an HTTP
/// proxy take the name.
#[tokio::test]
async fn a_host_under_onion_goes_through_socks5_alone() {
    let origin = Origin::start_named("list.onion", vec![Canned::ok(BODY)]).await;
    let map = [("list.onion", origin.address())];
    let socks = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
    let fixture = Lookups::new(&[]);
    let way = Way::new(through(ProxyKind::Socks5, &socks, &[]), password());
    let got = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("list.onion", "/l"),
        &way,
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    assert_eq!(
        socks.sent().connects,
        [format!("list.onion:{}", origin.port())]
    );
    assert!(fixture.asked().is_empty());

    let http = Proxy::http(&map, Act::Tunnel).await;
    let fixture = Lookups::new(&[]);
    let way = Way::new(through(ProxyKind::Http, &http, &[]), password());
    let said = fetched(
        &origin.strict().with_net(fixture.net()),
        origin.url_at("list.onion", "/l"),
        &way,
    )
    .await
    .expect_err("an HTTP proxy does not take a name under onion")
    .to_string();
    assert!(
        said.contains("an HTTP proxy, which can ask the public DNS"),
        "{said}"
    );
    clean(&said);
    assert!(fixture.opened().is_empty() && fixture.asked().is_empty());
    assert_eq!(http.sent().accepted, 0);

    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let fixture = Lookups::new(&[]);
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let way = Way::new(through(kind, &socks, &[]), password());
        let said = fetched(&fetcher, String::from("https://_x.onion/l"), &way)
            .await
            .expect_err("no route can be chosen")
            .to_string();
        assert!(
            said.contains("does not read as a name or an address"),
            "{said}"
        );
        assert!(fixture.opened().is_empty() && fixture.asked().is_empty());
    }
}

/// A host that `PeerName` does not read goes direct, as before the proxy, where no proxy covers
/// lists. Where one does, it is refused before any lookup and any socket.
#[tokio::test]
async fn a_host_that_does_not_read_goes_direct_or_nowhere() {
    let proxy = Proxy::socks5(&[], Act::Tunnel, None).await;
    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let _ = fetched(
        &fetcher,
        String::from("https://my_list.lan/l"),
        &Way::direct(),
    )
    .await;
    assert_eq!(fixture.asked(), ["my_list.lan"], "the path of today");

    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
    let said = fetched(&fetcher, String::from("https://my_list.lan/l"), &way)
        .await
        .expect_err("no route can be chosen")
        .to_string();
    assert!(
        said.contains("does not read as a name or an address"),
        "{said}"
    );
    assert!(fixture.asked().is_empty() && fixture.opened().is_empty());
    assert_eq!(proxy.sent().accepted, 0);
}

/// Hops of fixed forms, with each lookup and each socket counted: a change of scheme, a private
/// address, an IPv4-mapped one, and an address with a zone.
#[tokio::test]
async fn the_fixed_forms_of_a_redirect() {
    // (location, bypass, what the status says, the lookups)
    let cases: [(&str, &[&str], &str, &[&str]); 5] = [
        ("http://list.invalid/l", &[], "is not https", &[]),
        (
            "https://10.0.0.1/l",
            &[],
            "stays on the host and the port",
            &[],
        ),
        (
            "https://10.0.0.1/l",
            &["10.0.0.0/8"],
            "reaches a public address alone",
            &["10.0.0.1"],
        ),
        (
            "https://[::ffff:10.0.0.1]/l",
            &["10.0.0.0/8"],
            "reaches a public address alone",
            &["::ffff:10.0.0.1"],
        ),
        (
            "https://[fe80::1%25eth0]/l",
            &[],
            "holds no IPv6 address",
            &[],
        ),
    ];
    for (location, bypass, says, asked) in cases {
        let origin = Origin::start_named(
            "list.invalid",
            vec![Canned::status(302).with("location", location)],
        )
        .await;
        let map = [("list.invalid", origin.address())];
        let proxy = Proxy::socks5(&map, Act::Tunnel, Some((USER, PASSWORD))).await;
        let fixture = Lookups::new(&[]);
        let way = Way::new(through(ProxyKind::Socks5, &proxy, bypass), password());
        let said = fetched(
            &origin.strict().with_net(fixture.net()),
            origin.url_at("list.invalid", "/l"),
            &way,
        )
        .await
        .expect_err(location)
        .to_string();
        assert!(said.contains(says), "{location}: {said}");
        clean(&said);
        assert_eq!(fixture.asked(), asked, "{location}");
        assert_eq!(fixture.opened(), [proxy.address()], "{location}");
        assert_eq!(proxy.sent().connects.len(), 1, "{location}");
    }

    // An address with a zone, direct: refused as a URL, so no lookup and no socket.
    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let said = fetched(
        &fetcher,
        String::from("https://[fe80::1%25eth0]/l"),
        &Way::direct(),
    )
    .await
    .expect_err("a zone is not taken")
    .to_string();
    assert!(said.contains("holds no IPv6 address"), "{said}");
    assert!(fixture.asked().is_empty());
    assert!(fixture.opened().is_empty());
}

/// A case of a refusal of the proxy: its kind, what it does, the login it takes, and what the status
/// says.
type Case = (
    ProxyKind,
    Act,
    Option<(&'static str, &'static str)>,
    &'static str,
);

/// No status holds a byte of the credential, in each refusal of each kind: a proxy that is down, a
/// 407 whose reason phrase and body repeat the credential, a refused login, an answer that is not
/// a proxy's, and each credential that cannot go, which opens no socket at all.
#[tokio::test]
async fn no_status_holds_the_credential() {
    let echoed = format!(
        "HTTP/1.1 407 {PASSWORD} {}\r\nContent-Length: 10\r\n\r\n{USER}",
        ENCODED[0]
    );
    let cases: Vec<Case> = vec![
        (
            ProxyKind::Http,
            Act::Answer(echoed.into_bytes()),
            None,
            "the proxy refused the user",
        ),
        (
            ProxyKind::Socks5,
            Act::Tunnel,
            Some((USER, "another")),
            "the proxy refused the user and the password",
        ),
        (
            ProxyKind::Socks5,
            Act::Answer(vec![0x04, 0x5a]),
            None,
            "Check that it is a SOCKS5 proxy",
        ),
        (
            ProxyKind::Http,
            Act::Answer(b"SSH-2.0-OpenSSH\r\n".to_vec()),
            None,
            "not an HTTP head",
        ),
    ];
    for (kind, act, login, says) in cases {
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&[], act, login).await,
            ProxyKind::Http => Proxy::http(&[], act).await,
        };
        let fixture = Lookups::new(&[]);
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let way = Way::new(through(kind, &proxy, &[]), password());
        let said = fetched(&fetcher, String::from("https://list.invalid/l"), &way)
            .await
            .expect_err(says)
            .to_string();
        assert!(said.contains(says), "{said}");
        assert!(
            said.contains(&format!(
                "through the proxy {}://{}",
                kind.scheme(),
                proxy.address()
            )),
            "{said}"
        );
        clean(&said);
        clean(&format!("{way:?}"));
    }

    // A proxy that is down.
    let mut proxy = Proxy::socks5(&[], Act::Tunnel, None).await;
    proxy.stop().await;
    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
    let said = fetched(&fetcher, String::from("https://list.invalid/l"), &way)
        .await
        .expect_err("the proxy is down")
        .to_string();
    assert!(
        said.contains(&format!("through the proxy socks5://{}", proxy.address())),
        "{said}"
    );
    assert!(
        said.contains(&std::io::ErrorKind::ConnectionRefused.to_string()),
        "{said}"
    );
    clean(&said);

    // A credential that cannot go: no socket opens, and the proxy is never reached.
    let long = "p".repeat(256);
    let credentials: [(ProxyKind, Option<Credential>, &str); 4] = [
        (ProxyKind::Socks5, None, "the proxy needs a password"),
        (
            ProxyKind::Http,
            Some(Credential::Unreadable),
            "the password of the proxy is unreadable",
        ),
        (
            ProxyKind::Socks5,
            Some(Credential::Password(Secret::new(&long))),
            "longer than SOCKS5 carries",
        ),
        (
            ProxyKind::Http,
            Some(Credential::Password(Secret::new(format!(
                "{PASSWORD}\u{1}"
            )))),
            "Basic does not carry",
        ),
    ];
    for (kind, credential, says) in credentials {
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&[], Act::Tunnel, None).await,
            ProxyKind::Http => Proxy::http(&[], Act::Tunnel).await,
        };
        let fixture = Lookups::new(&[]);
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let way = Way::new(through(kind, &proxy, &[]), Password::new(credential));
        let said = fetched(&fetcher, String::from("https://list.invalid/l"), &way)
            .await
            .expect_err(says)
            .to_string();
        assert!(said.contains(says), "{said}");
        clean(&said);
        clean(&format!("{way:?}"));
        assert!(fixture.opened().is_empty(), "{says}: a socket opened");
        assert!(fixture.asked().is_empty());
        assert_eq!(proxy.sent().accepted, 0);
    }
}

/// The rule of the outbound proxy, for the downloads of lists: where the proxy
/// cannot carry the request, the fetch fails and no direct socket opens. The fixture knows the
/// host and an origin listens there, so a direct attempt would succeed. Each case is a proxy of
/// each kind that is down, that does not know the host, and that answers what is not a proxy's.
/// Break: fall back to a direct hop after a failure of the proxy.
#[tokio::test]
async fn a_proxy_that_cannot_carry_the_request_leaves_no_direct_socket() {
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        for case in ["down", "unmapped", "not a proxy"] {
            let origin = Origin::start_named("list.invalid", vec![Canned::ok(BODY)]).await;
            let act = match case {
                "not a proxy" => Act::Answer(b"SSH-2.0-OpenSSH\r\n".to_vec()),
                _ => Act::Tunnel,
            };
            let mut proxy = match kind {
                ProxyKind::Socks5 => Proxy::socks5(&[], act, None).await,
                ProxyKind::Http => Proxy::http(&[], act).await,
            };
            if case == "down" {
                proxy.stop().await;
            }
            let fixture = Lookups::new(&[("list.invalid", LOOPBACK)]);
            let way = Way::new(
                routes(kind, proxy.address(), &[RequestKind::Blocklists], &[], None),
                Password::default(),
            );
            let got = fetched(
                &origin.strict().with_net(fixture.net()),
                origin.url_at("list.invalid", "/l"),
                &way,
            )
            .await;
            let said = got.expect_err(case).to_string();
            assert!(
                said.contains("through the proxy"),
                "{kind:?} {case}: {said}"
            );
            assert!(fixture.asked().is_empty(), "{kind:?} {case}: a lookup");
            let opened = fixture.opened();
            assert!(
                opened.iter().all(|at| *at == proxy.address()),
                "{kind:?} {case}: a direct socket {opened:?}"
            );
            assert!(origin.requests().is_empty(), "{kind:?} {case}: reached");
        }
    }
}

/// The `Debug` of a way says whether a password is set, and never the password or the user.
#[test]
fn a_way_prints_no_credential() {
    let address = SocketAddr::from(([192, 0, 2, 10], 1080));
    for password in [
        password(),
        Password::new(Some(Credential::Unreadable)),
        Password::default(),
    ] {
        let way = Way::new(
            routes(
                ProxyKind::Socks5,
                address,
                &[RequestKind::Blocklists],
                &[],
                Some(USER),
            ),
            password,
        );
        let printed = format!("{way:?}");
        clean(&printed);
        assert!(printed.contains("Password("), "{printed}");
    }
}

/// A direct connection that fails names the address, the kind and the code of the error, in the
/// words of `did not accept a connection`.
#[tokio::test]
async fn a_direct_connection_that_fails_names_its_kind() {
    // A port that refuses: bound, and never listening. A listener dropped is no such port, because
    // a child of another test can hold a copy of it until its `exec`, which takes the connect.
    // Linux refuses a connect to such a socket. Another system can drop the SYN instead, so one
    // connect must be refused within a second, and the test fails at once where it is not.
    let refusing = tokio::net::TcpSocket::new_v4().unwrap();
    refusing.bind((LOOPBACK, 0).into()).unwrap();
    let closed = refusing.local_addr().unwrap();
    let connected =
        std::net::TcpStream::connect_timeout(&closed, std::time::Duration::from_secs(1));
    assert!(
        connected
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused),
        "a socket bound and never listening at {closed} does not refuse a connect on this system: \
         {connected:?}"
    );
    let port = closed.port();
    let fixture = Lookups::new(&[("lists.lan", LOOPBACK)]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let said = fetched(
        &fetcher,
        format!("https://lists.lan:{port}/l"),
        &Way::direct(),
    )
    .await
    .expect_err("nothing listens")
    .to_string();
    assert!(
        said.starts_with(&format!("127.0.0.1:{port} did not accept a connection: ")),
        "{said}"
    );
    assert!(
        said.contains(&std::io::ErrorKind::ConnectionRefused.to_string()),
        "{said}"
    );
    assert!(said.contains("(os error "), "{said}");
}

/// A proxy that stops answering after the method offer: the fetch ends at its timeout, and the
/// proxy sees its socket close. The test waits for the stall, not for a time.
#[tokio::test]
async fn a_proxy_that_stops_answering_ends_at_the_timeout() {
    let proxy = Proxy::socks5(&[], Act::Stall, None).await;
    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
        .with_net(fixture.net());
    let way = Way::new(
        routes(
            ProxyKind::Socks5,
            proxy.address(),
            &[RequestKind::Blocklists],
            &[],
            None,
        ),
        Password::default(),
    );
    let mut asked = asking(String::from("https://list.invalid/l"));
    asked.timeout = Duration::from_secs(1);
    let running = tokio::spawn(async move { fetcher.fetch(&asked, &way).await });
    proxy.stalled().await;
    let said = tokio::time::timeout(super::fakes::BOUND, running)
        .await
        .expect("the fetch did not end")
        .unwrap()
        .expect_err("the proxy said nothing")
        .to_string();
    assert!(
        said.contains("the fetch took longer than 1 seconds"),
        "{said}"
    );
    proxy.closed().await;
}

/// A body that stalls after the tunnel opened: the fetch ends at its timeout, and the origin sees
/// the stream close.
#[tokio::test]
async fn a_body_that_stalls_through_the_tunnel_ends_at_the_timeout() {
    let origin = Stalling::start("list.invalid").await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, None).await;
    let fixture = Lookups::new(&[]);
    let fetcher = Fetcher::with_roots(origin.roots(), "test").with_net(fixture.net());
    let way = Way::new(
        routes(
            ProxyKind::Socks5,
            proxy.address(),
            &[RequestKind::Blocklists],
            &[],
            None,
        ),
        Password::default(),
    );
    let mut asked = asking(format!("https://list.invalid:{}/l", origin.port()));
    asked.timeout = Duration::from_secs(2);
    let running = tokio::spawn(async move { fetcher.fetch(&asked, &way).await });
    origin.stalled().await;
    let said = tokio::time::timeout(super::fakes::BOUND, running)
        .await
        .expect("the fetch did not end")
        .unwrap()
        .expect_err("the body never ended")
        .to_string();
    assert!(
        said.contains("the fetch took longer than 2 seconds"),
        "{said}"
    );
    origin.closed().await;
    assert!(fixture.asked().is_empty());
}

/// The leg of a hop by hand: the routes, the first URL, the location (none for the first hop), and
/// what the hop must give.
enum Want {
    /// Through the proxy of the routes, to this destination.
    Proxied(&'static str),
    /// Direct, with the public rule where it is true.
    Direct(bool),
    /// Refused, with these words in the status.
    Refused(&'static str),
}

/// The routes of the table: none, SOCKS5 or HTTP for lists, or SOCKS5 for ACME alone, each with
/// `lan` and `10.0.0.0/8` in the bypass list.
fn table_routes(name: &str) -> Routes {
    let proxy = SocketAddr::from(([192, 0, 2, 10], 1080));
    let bypass = ["lan", "10.0.0.0/8"];
    match name {
        "socks" => routes(
            ProxyKind::Socks5,
            proxy,
            &[RequestKind::Blocklists],
            &bypass,
            None,
        ),
        "http" => routes(
            ProxyKind::Http,
            proxy,
            &[RequestKind::Blocklists],
            &bypass,
            None,
        ),
        "acme" => routes(
            ProxyKind::Socks5,
            proxy,
            &[RequestKind::Acme],
            &bypass,
            None,
        ),
        _ => Routes::direct(),
    }
}

/// Each hop of a table written by hand gives its leg.
#[test]
fn the_leg_of_each_hop_of_the_table() {
    use Want::{Direct, Proxied, Refused};
    const STAYS: &str = "stays on the host and the port";
    const UNREAD: &str = "does not read as a name or an address";
    let cases: [(&str, &str, Option<&str>, Want); 29] = [
        (
            "socks",
            "https://list.example/l",
            None,
            Proxied("list.example:443"),
        ),
        (
            "socks",
            "https://List.Example./l",
            None,
            Proxied("list.example:443"),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("/m"),
            Proxied("list.example:443"),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://LIST.example/m"),
            Proxied("list.example:443"),
        ),
        // A final dot is another host as written, so the redirect is refused, which fails safe.
        (
            "socks",
            "https://list.example/l",
            Some("https://LIST.example./m"),
            Refused(STAYS),
        ),
        (
            "socks",
            "https://list.example:8443/l",
            Some("https://list.example/m"),
            Refused(STAYS),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://mirror.example/m"),
            Refused(STAYS),
        ),
        ("socks", "https://nas.lan/l", None, Direct(false)),
        (
            "socks",
            "https://nas.lan/l",
            Some("https://mirror.example/m"),
            Refused(STAYS),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://nas.lan/m"),
            Direct(true),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://10.1.2.3/m"),
            Direct(true),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://[::ffff:10.1.2.3]/m"),
            Direct(true),
        ),
        (
            "socks",
            "https://list.example/l",
            Some("https://localhost:8443/m"),
            Direct(true),
        ),
        (
            "socks",
            "https://[2001:db8::1]/l",
            None,
            Proxied("[2001:db8::1]:443"),
        ),
        // Two spellings of one address are two hosts as written: refused through the proxy, and
        // held to the public rule direct.
        (
            "socks",
            "https://[2001:db8::1]/l",
            Some("https://[2001:0db8:0:0::1]/m"),
            Refused(STAYS),
        ),
        (
            "none",
            "https://[2001:db8::1]/l",
            Some("https://[2001:0db8:0:0::1]/m"),
            Direct(true),
        ),
        (
            "none",
            "https://list.example/l",
            Some("https://other.example/m"),
            Direct(true),
        ),
        (
            "none",
            "https://list.example/l",
            Some("?v=2"),
            Direct(false),
        ),
        ("acme", "https://list.example/l", None, Direct(false)),
        ("none", "https://x.onion/l", None, Refused("under onion")),
        ("acme", "https://X.Onion./l", None, Refused("under onion")),
        ("socks", "https://x.onion/l", None, Proxied("x.onion:443")),
        (
            "socks",
            "https://list.example/l",
            Some("https://x.onion/m"),
            Refused(STAYS),
        ),
        (
            "http",
            "https://list.example/l",
            Some("https://x.onion/m"),
            Refused("an HTTP proxy"),
        ),
        ("http", "https://x.onion/l", None, Refused("an HTTP proxy")),
        (
            "http",
            "https://list.example/l",
            None,
            Proxied("list.example:443"),
        ),
        ("socks", "https://_x.onion/l", None, Refused(UNREAD)),
        ("none", "https://_x.onion/l", None, Refused("under onion")),
        ("none", "https://my_host.lan/l", None, Direct(false)),
    ];
    for (name, first, location, want) in cases {
        let routes = table_routes(name);
        let first = Address::of(first).unwrap();
        let (hop, index) = match location {
            None => (first.clone(), 0),
            Some(location) => (Address::of(&first.beside(location).unwrap()).unwrap(), 1),
        };
        let got = leg(&routes, &first, &hop, index);
        let case = format!("{name} {first:?} {location:?}: {got:?}");
        match (want, &got) {
            (Proxied(to), Ok(Leg::Proxied { route, destination })) => {
                assert_eq!(destination.to_string(), to, "{case}");
                let Route::Proxy { proxy, .. } = route else {
                    panic!("{case}");
                };
                assert_eq!(Some(proxy), routes.proxy(), "{case}");
            }
            (Direct(elsewhere), Ok(Leg::Direct { elsewhere: said })) => {
                assert_eq!(*said, elsewhere, "{case}");
            }
            (Refused(words), Err(problem)) => {
                assert!(problem.to_string().contains(words), "{case}");
            }
            _ => panic!("{case}"),
        }
    }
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

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[usize::try_from((self.next() >> 11) % from.len() as u64).unwrap()]
    }

    fn chance(&mut self) -> bool {
        self.next() >> 63 == 0
    }
}

const HOSTS: [&str; 15] = [
    "list.example",
    "List.Example.",
    "nas.lan",
    "LAN",
    "plan",
    "10.1.2.3",
    "192.0.2.1",
    "203.0.113.9",
    "localhost",
    "a.localhost",
    "x.onion",
    "_x.Onion",
    "my_host.lan",
    "[2001:db8::1]",
    "[::ffff:10.0.0.1]",
];
const PORTS: [&str; 3] = ["", ":443", ":8443"];

/// The invariants of the leg of a hop, over drawn routes, first URLs and locations, with no copy of
/// the rules that `leg` applies:
///
/// - The route of a hop is its own: the same hop gives the same leg after any first URL, except that
///   a direct hop can carry the public rule, and a proxied hop can be refused as a redirect to
///   another host or port.
/// - A redirect to the first URL itself is never another host.
/// - A proxied hop goes through the proxy of the routes, and no routes without a proxy give one.
/// - No host under onion goes direct.
///
/// Each outcome is met, so no invariant holds by having nothing to hold.
#[test]
fn each_hop_takes_its_own_route() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let proxy = SocketAddr::from(([192, 0, 2, 10], 1080));
    let (mut proxied, mut direct_elsewhere, mut refused) = (0, 0, 0);
    for _ in 0..20_000 {
        let mut bypass = Vec::new();
        for entry in ["lan", "10.0.0.0/8", "192.0.2.1"] {
            if draws.chance() {
                bypass.push(entry);
            }
        }
        let kinds = match draws.chance() {
            true => vec![RequestKind::Blocklists],
            false => vec![RequestKind::Acme],
        };
        let kind = match draws.chance() {
            true => ProxyKind::Socks5,
            false => ProxyKind::Http,
        };
        let routes = match draws.chance() || draws.chance() {
            true => routes(kind, proxy, &kinds, &bypass, None),
            false => Routes::direct(),
        };
        let first = format!("https://{}{}/l", draws.pick(&HOSTS), draws.pick(&PORTS));
        let Ok(first) = Address::of(&first) else {
            continue;
        };
        let location = match draws.pick(&["absolute", "network", "path", "relative", "query"]) {
            "absolute" => format!("https://{}{}/m", draws.pick(&HOSTS), draws.pick(&PORTS)),
            "network" => format!("//{}{}/m", draws.pick(&HOSTS), draws.pick(&PORTS)),
            "path" => String::from("/m"),
            "relative" => String::from("m"),
            _ => String::from("?v=2"),
        };
        let Ok(hop) = first.beside(&location).and_then(|url| Address::of(&url)) else {
            continue;
        };
        let alone = leg(&routes, &hop, &hop, 0);
        let after = leg(&routes, &first, &hop, 1);
        let case = format!("{routes:?} {first:?} {hop:?}: {alone:?} then {after:?}");
        assert_eq!(
            leg(&routes, &hop, &hop, 1),
            alone,
            "a redirect to itself: {case}"
        );
        match (&alone, &after) {
            (Ok(Leg::Proxied { .. }), Ok(Leg::Proxied { .. })) => {
                proxied += 1;
                assert_eq!(after, alone, "{case}");
            }
            (Ok(Leg::Proxied { .. }), Err(problem)) => {
                refused += 1;
                assert!(problem.to_string().contains("stays on the host"), "{case}");
            }
            (Ok(Leg::Direct { elsewhere: false }), Ok(Leg::Direct { elsewhere })) => {
                direct_elsewhere += usize::from(*elsewhere);
            }
            (Err(first_time), Err(again)) => assert_eq!(again, first_time, "{case}"),
            _ => panic!("the route changed with the first URL: {case}"),
        }
        if let Ok(Leg::Proxied { route, .. }) = &alone {
            let Route::Proxy { proxy, .. } = route else {
                panic!("{case}");
            };
            assert_eq!(Some(proxy), routes.proxy(), "{case}");
        }
        if under_onion(&hop.host) {
            assert!(!matches!(alone, Ok(Leg::Direct { .. })), "{case}");
        }
    }
    assert!(proxied > 0 && direct_elsewhere > 0 && refused > 0);
}
