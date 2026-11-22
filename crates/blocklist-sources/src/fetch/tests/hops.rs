//! The rule of every hop. Each lookup and each
//! socket goes through the fixture, so "nothing was opened" can fail: the controls are the tests that
//! fetch a body.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tadoru_core::ProxyKind;

use super::fakes::{Act, Lookups, Proxy};
use super::proxied::{BODY, LOOPBACK, PASSWORD, USER, password, through};
use super::*;

/// An address on the internet that the fixture opens on loopback in its place.
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const OTHER_PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
const TEN: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

async fn fetched(
    fetcher: &Fetcher,
    url: String,
    private: bool,
    way: &Way,
) -> Result<Fetched, Problem> {
    let asking = Asking {
        url,
        etag: None,
        modified: None,
        limit: 1024 * 1024,
        timeout: Duration::from_secs(10),
        private,
    };
    tokio::time::timeout(super::fakes::BOUND, fetcher.fetch(&asking, way))
        .await
        .expect("the fetch did not end")
}

/// The kind and the text of a refusal.
fn refused(got: Result<Fetched, Problem>) -> (Unreached, String) {
    match got {
        Err(Problem::Unreachable(kind, text)) => (kind, text),
        other => panic!("{other:?}"),
    }
}

/// A first hop at `127.0.0.1` and at a name that answers `10.0.0.1` is refused with no socket
/// opened, and the refusal names the address and the setting; with `private = true` the loopback
/// one is fetched. Break: drop the rule on the first hop, or ignore `private`.
#[tokio::test]
async fn a_first_hop_inside_needs_private() {
    let origin = Origin::start_named("lists.lan", vec![Canned::ok(BODY)]).await;
    let fixture = Lookups::new(&[("lists.lan", LOOPBACK), ("far.lan", TEN)]);
    let fetcher = origin.strict().with_net(fixture.net());
    for url in [
        origin.url_at("lists.lan", "/l"),
        format!("https://127.0.0.1:{}/l", origin.port()),
        String::from("https://far.lan/l"),
    ] {
        let (kind, text) = refused(fetched(&fetcher, url.clone(), false, &Way::direct()).await);
        assert_eq!(kind, Unreached::Inside, "{url}: {text}");
        assert!(text.contains("private = true"), "{text}");
        assert!(
            text.contains("127.0.0.1") || text.contains("10.0.0.1"),
            "{text}"
        );
    }
    assert!(fixture.opened().is_empty(), "{:?}", fixture.opened());
    let got = fetched(
        &fetcher,
        origin.url_at("lists.lan", "/l"),
        true,
        &Way::direct(),
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    assert_eq!(fixture.opened(), [origin.address()]);
}

/// A name that answered a public address, then redirects on the same host and now answers
/// `10.0.0.1`: refused at the second hop, with one socket opened. Break: reuse the first lookup for a
/// same-host hop, or skip the rule on a same-host redirect.
#[tokio::test]
async fn a_same_host_redirect_that_now_answers_inside_is_refused() {
    let origin = Origin::start_named(
        "lists.example",
        vec![Canned::status(302).with("location", "/next")],
    )
    .await;
    let fixture = Lookups::new(&[]);
    fixture.then_answer("lists.example", &[PUBLIC]);
    fixture.then_answer("lists.example", &[TEN]);
    fixture.stand_in(PUBLIC, origin.address());
    let fetcher = origin.strict().with_net(fixture.net());
    let (kind, text) = refused(
        fetched(
            &fetcher,
            origin.url_at("lists.example", "/l"),
            false,
            &Way::direct(),
        )
        .await,
    );
    assert_eq!(kind, Unreached::Inside, "{text}");
    assert_eq!(fixture.asked(), ["lists.example", "lists.example"]);
    assert_eq!(
        fixture.opened(),
        [SocketAddr::new(PUBLIC, origin.port())],
        "the second hop opened a socket"
    );
    assert_eq!(origin.requests().len(), 1);
}

/// With `private = true`, a redirect to another host that answers inside, and a redirect to
/// the same host on another port, are refused as a redirect inside. Break: let `private` reach past
/// the host and the port that the source names.
#[tokio::test]
async fn private_does_not_reach_past_the_first_host_and_port() {
    let origin = Origin::start_for(&["lists.lan", "mirror.lan"], vec![]).await;
    let other_port = origin.port().wrapping_add(1).max(1);
    for location in [
        origin.url_at("mirror.lan", "/l"),
        format!("https://lists.lan:{other_port}/l"),
    ] {
        origin.then(Canned::status(302).with("location", &location));
        let fixture = Lookups::new(&[("lists.lan", LOOPBACK), ("mirror.lan", TEN)]);
        let fetcher = origin.strict().with_net(fixture.net());
        let (kind, text) = refused(
            fetched(
                &fetcher,
                origin.url_at("lists.lan", "/l"),
                true,
                &Way::direct(),
            )
            .await,
        );
        assert_eq!(kind, Unreached::RedirectedInside, "{location}: {text}");
        assert!(text.contains("no other"), "{text}");
        assert_eq!(fixture.opened(), [origin.address()], "{location}");
    }
}

/// With `private = true`, a first host that answers an address no source reaches is
/// refused with no socket, in every translated form of one. Break: let `private` allow every
/// address, or read the outer address alone.
#[tokio::test]
async fn private_never_reaches_what_no_source_reaches() {
    let forms = [
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
        "::",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::e000:1",
        "2002:a9fe:a9fe::1",
    ];
    for form in forms {
        let address: IpAddr = form.parse().unwrap();
        let fixture = Lookups::new(&[("box.lan", address)]);
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let (kind, text) = refused(
            fetched(
                &fetcher,
                String::from("https://box.lan/l"),
                true,
                &Way::direct(),
            )
            .await,
        );
        assert_eq!(kind, Unreached::Forbidden, "{form}: {text}");
        assert!(fixture.opened().is_empty(), "{form}");
    }
}

/// A split answer connects to the public address alone; where every public one refuses its
/// connection, the fetch fails with no socket to the inside one. Break: fall back to the inside
/// address, or refuse the whole answer.
#[tokio::test]
async fn a_split_answer_takes_the_public_address_and_never_falls_back() {
    let origin = Origin::start_named("lists.example", vec![Canned::ok(BODY)]).await;
    let fixture = Lookups::new(&[]);
    fixture.then_answer("lists.example", &[TEN, PUBLIC]);
    fixture.stand_in(PUBLIC, origin.address());
    let fetcher = origin.strict().with_net(fixture.net());
    let got = fetched(
        &fetcher,
        origin.url_at("lists.example", "/l"),
        false,
        &Way::direct(),
    )
    .await;
    assert!(matches!(got, Ok(Fetched::Body { .. })), "{got:?}");
    assert_eq!(fixture.opened(), [SocketAddr::new(PUBLIC, origin.port())]);

    let fixture = Lookups::new(&[]);
    fixture.then_answer("lists.example", &[TEN, PUBLIC, OTHER_PUBLIC]);
    fixture.refuse(SocketAddr::new(PUBLIC, origin.port()));
    fixture.refuse(SocketAddr::new(OTHER_PUBLIC, origin.port()));
    let fetcher = origin.strict().with_net(fixture.net());
    let (kind, text) = refused(
        fetched(
            &fetcher,
            origin.url_at("lists.example", "/l"),
            false,
            &Way::direct(),
        )
        .await,
    );
    assert_eq!(kind, Unreached::Unconnected, "{text}");
    assert_eq!(
        fixture.opened(),
        [
            SocketAddr::new(PUBLIC, origin.port()),
            SocketAddr::new(OTHER_PUBLIC, origin.port())
        ]
    );
}

/// Through the proxy, a host that is an address inside, or a name of the house by its form, is
/// refused before anything reaches the proxy (`localhost` never goes to the proxy: the routes send
/// it direct, where its lookup meets the rule of an address); with `private = true` a name of the house goes to the
/// proxy, and an address that no source reaches does not. An ordinary name goes to the proxy.
/// A host that reads as a number goes nowhere at all, which
/// `a_host_that_reads_as_a_number_goes_nowhere` holds. Break: drop the check of the address, of a single label, or of the special names.
#[tokio::test]
async fn through_the_proxy_the_host_is_held_to_what_can_be_seen() {
    let refused_hosts = [
        "https://10.0.0.1/l",
        "https://[::ffff:10.0.0.1]/l",
        "https://127.0.0.1/l",
        "https://nas/l",
        "https://x.local/l",
        "https://x.home.arpa/l",
        "https://box.internal/l",
    ];
    for url in refused_hosts {
        let proxy = Proxy::socks5(&[], Act::Tunnel, Some((USER, PASSWORD))).await;
        let fixture = Lookups::new(&[]);
        let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let (kind, text) = refused(fetched(&fetcher, String::from(url), false, &way).await);
        assert_eq!(kind, Unreached::Inside, "{url}: {text}");
        assert!(text.contains("private = true"), "{url}: {text}");
        assert!(fixture.opened().is_empty(), "{url}");
        assert_eq!(proxy.sent().accepted, 0, "{url}");
    }
    for (url, reaches) in [
        ("https://nas/l", true),
        ("https://x.local/l", true),
        ("https://10.0.0.1/l", true),
        ("https://lists.example/l", true),
        ("https://169.254.169.254/l", false),
    ] {
        let private = url != "https://lists.example/l";
        let proxy = Proxy::socks5(&[], Act::Tunnel, Some((USER, PASSWORD))).await;
        let fixture = Lookups::new(&[]);
        let way = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
        let fetcher = Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
            .with_net(fixture.net());
        let got = fetched(&fetcher, String::from(url), private, &way).await;
        assert!(got.is_err(), "the fake proxy maps no origin: {got:?}");
        assert_eq!(
            fixture.opened() == [proxy.address()],
            reaches,
            "{url}: {got:?}"
        );
    }
}

/// A host that reads as a number in another form than four decimal parts goes nowhere, `private`
/// or not, direct or through the proxy: no lookup, no socket, nothing to the proxy.
/// Break: send `0xa9fea9fe` to the proxy as a name.
#[tokio::test]
async fn a_host_that_reads_as_a_number_goes_nowhere() {
    for host in [
        "0xa9fea9fe",
        "0x0",
        "0xe0000001",
        "0xffffffff",
        "2851995134",
        "169.254",
        "0251.0376.0251.0376",
    ] {
        let url = format!("https://{host}/l");
        for private in [false, true] {
            let proxy = Proxy::socks5(&[], Act::Tunnel, Some((USER, PASSWORD))).await;
            let fixture = Lookups::new(&[]);
            let through_proxy = Way::new(through(ProxyKind::Socks5, &proxy, &[]), password());
            for way in [&through_proxy, &Way::direct()] {
                let fetcher =
                    Fetcher::with_roots(tokio_rustls::rustls::RootCertStore::empty(), "test")
                        .with_net(fixture.net());
                let (kind, text) = refused(fetched(&fetcher, url.clone(), private, way).await);
                assert_eq!(kind, Unreached::Forbidden, "{url}: {text}");
                assert!(text.contains("four decimal"), "{url}: {text}");
            }
            assert!(fixture.asked().is_empty(), "{url}: {:?}", fixture.asked());
            assert!(fixture.opened().is_empty(), "{url}: {:?}", fixture.opened());
            assert_eq!(proxy.sent().accepted, 0, "{url}");
        }
    }
}
