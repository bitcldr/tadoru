//! The check against the fake feed on the real clock: the routes, the credential, each answer,
//! the bounds of a page, and what the request tells.

use std::sync::Mutex;

use base64::Engine as _;
use tadoru_core::{Bypass, Version};

use super::fakes::{Act, Proxy, answer, full_page, json, releases};
use super::*;
use crate::release_check::{OWNER, REPOSITORY, Reason, link};

/// A marker of the credential, which no failure and no `Debug` may hold.
const SECRET: &str = "pw-marker-6c1f";
const USER: &str = "user-marker-93ad";

fn assert_no_credential(text: &str) {
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{SECRET}"));
    for marker in [SECRET, USER, basic.as_str()] {
        assert!(!text.contains(marker), "{text:?} holds {marker:?}");
    }
}

/// The value of Basic for `user` and `password`.
fn token(user: &str, password: &str) -> String {
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {token}")
}

/// The header of Basic for `user` and `password`, in lower case.
fn basic(user: &str, password: &str) -> String {
    format!("proxy-authorization: {}", token(user, password)).to_ascii_lowercase()
}

/// A fake feed whose page 1 has the release `v1.2.0`.
async fn one_release(authority: &Authority) -> FakeFeed {
    FakeFeed::start(authority, NAME, |_: &Asked| {
        Reply::Bytes(json(&releases(&["v1.2.0"])))
    })
    .await
}

#[tokio::test]
async fn a_page_arrives_through_each_kind_of_proxy() {
    for (kind, user) in [
        (ProxyKind::Socks5, None),
        (ProxyKind::Socks5, Some(USER)),
        (ProxyKind::Http, None),
        (ProxyKind::Http, Some(USER)),
    ] {
        let authority = Authority::new();
        let fake = one_release(&authority).await;
        let map = [(NAME, fake.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel).await,
            ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
        };
        // No entry: a lookup of the name would fail.
        let lookups = Lookups::new(&[]);
        let way = Way::new(through(kind, proxy.address(), user), password(SECRET));
        let found = feed_of(&authority, &fake, &lookups)
            .check(&way, wall, Gate::Open)
            .await
            .unwrap();
        assert_eq!(versions(&found), ["1.2.0"]);
        let sent = proxy.sent();
        assert_eq!(sent.connects, [format!("{NAME}:{}", fake.port())]);
        match (kind, user) {
            (ProxyKind::Socks5, None) => assert!(sent.logins.is_empty()),
            (ProxyKind::Socks5, Some(_)) => {
                assert_eq!(
                    sent.logins,
                    [(USER.as_bytes().to_vec(), SECRET.as_bytes().to_vec())]
                );
            }
            (ProxyKind::Http, None) => {
                assert!(
                    !sent.heads[0]
                        .to_ascii_lowercase()
                        .contains("proxy-authorization")
                );
            }
            (ProxyKind::Http, Some(_)) => {
                assert!(
                    sent.heads[0]
                        .to_ascii_lowercase()
                        .contains(&basic(USER, SECRET).to_ascii_lowercase())
                );
            }
        }
        assert!(lookups.asked().is_empty(), "the machine looked the name up");
        assert_eq!(
            lookups.opened(),
            [proxy.address()],
            "a socket went elsewhere"
        );
        // The request to the feed holds nothing of the credential.
        assert_no_credential(&fake.asked()[0].head);
    }
}

#[tokio::test]
async fn a_direct_page_asks_the_fixture() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let found = feed_of(&authority, &fake, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap();
    assert_eq!(versions(&found), ["1.2.0"]);
    assert_eq!(lookups.asked(), [NAME]);
    assert_eq!(lookups.opened(), [fake.address()]);
}

#[tokio::test]
async fn a_direct_check_that_cannot_connect_is_connect() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let way = Way::new(Routes::direct(), None);
    // A lookup that fails, and a name with no address: no socket.
    for lookups in [Lookups::new(&[]), Lookups::empty_for(NAME)] {
        let failure = feed_of(&authority, &fake, &lookups)
            .check(&way, wall, Gate::Open)
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Connect, "{failure}");
        assert!(
            failure
                .message()
                .contains(&format!("{NAME}:{}", fake.port())),
            "{failure}"
        );
        assert!(lookups.opened().is_empty());
    }
    // An address that refuses.
    let refusing: IpAddr = "192.0.2.1".parse().unwrap();
    let lookups = Lookups::refusing(&[(NAME, refusing)], &[refusing]);
    let failure = feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Connect, "{failure}");
    assert!(failure.message().contains("192.0.2.1"), "{failure}");
    assert!(
        failure.message().contains("did not accept a connection"),
        "{failure}"
    );
    assert_eq!(fake.accepted(), 0);
}

#[tokio::test]
async fn the_addresses_of_the_lookup_are_tried_in_their_order() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let refusing: IpAddr = "192.0.2.1".parse().unwrap();
    // The first answer refuses, and the second is loopback: a private answer is connected to.
    let lookups = Lookups::refusing(&[(NAME, refusing), (NAME, loopback())], &[refusing]);
    let found = feed_of(&authority, &fake, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap();
    assert_eq!(versions(&found), ["1.2.0"]);
    assert_eq!(
        lookups.opened(),
        [SocketAddr::new(refusing, fake.port()), fake.address()]
    );
}

#[tokio::test]
async fn a_proxy_that_fails_is_proxy_and_nothing_goes_direct() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let map = [(NAME, fake.address())];
    let mut down = Proxy::socks5(&map, Act::Tunnel).await;
    down.stop().await;
    let mut down_http = Proxy::http(&map, Act::Tunnel).await;
    down_http.stop().await;
    // Proxies that know no feed: SOCKS5 answers host unreachable, HTTP answers 502.
    let unknown = Proxy::socks5(&[], Act::Tunnel).await;
    let unknown_http = Proxy::http(&[], Act::Tunnel).await;
    for (kind, address) in [
        (ProxyKind::Socks5, down.address()),
        (ProxyKind::Http, down_http.address()),
        (ProxyKind::Socks5, unknown.address()),
        (ProxyKind::Http, unknown_http.address()),
    ] {
        let lookups = Lookups::new(&[(NAME, loopback())]);
        let way = Way::new(through(kind, address, None), None);
        let failure = feed_of(&authority, &fake, &lookups)
            .check(&way, wall, Gate::Open)
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
        assert!(
            failure.message().contains(&address.to_string()),
            "{failure}"
        );
        assert!(lookups.asked().is_empty());
        assert_eq!(lookups.opened(), [address]);
    }
    assert_eq!(fake.accepted(), 0, "a page went direct");
}

#[tokio::test]
async fn a_host_of_the_bypass_list_and_another_kind_go_direct() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let proxy = Proxy::socks5(&[(NAME, fake.address())], Act::Tunnel).await;
    let at = ProxyAddress::new(ProxyKind::Socks5, proxy.address());
    let bypass = Routes::new(
        at,
        vec![RequestKind::Updates],
        vec![Bypass::parse("invalid").unwrap()],
        None,
    )
    .unwrap();
    let other_kinds = Routes::new(
        at,
        vec![RequestKind::Blocklists, RequestKind::Acme],
        Vec::new(),
        None,
    )
    .unwrap();
    for routes in [bypass, other_kinds] {
        let lookups = Lookups::new(&[(NAME, loopback())]);
        let found = feed_of(&authority, &fake, &lookups)
            .check(&Way::new(routes, None), wall, Gate::Open)
            .await
            .unwrap();
        assert_eq!(versions(&found), ["1.2.0"]);
        assert_eq!(lookups.asked(), [NAME]);
        assert_eq!(lookups.opened(), [fake.address()]);
    }
    assert_eq!(proxy.sent().accepted, 0);
}

#[tokio::test]
async fn a_change_of_the_route_reaches_the_next_check() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let proxy = Proxy::http(&[(NAME, fake.address())], Act::Tunnel).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let feed = feed_of(&authority, &fake, &lookups);
    let way = Way::new(Routes::direct(), None);
    feed.check(&way, wall, Gate::Open).await.unwrap();
    way.set_routes(through(ProxyKind::Http, proxy.address(), None));
    feed.check(&way, wall, Gate::Open).await.unwrap();
    assert_eq!(
        lookups.asked(),
        [NAME],
        "the second check looked the name up"
    );
    assert_eq!(lookups.opened(), [fake.address(), proxy.address()]);
    way.set_routes(Routes::direct());
    feed.check(&way, wall, Gate::Open).await.unwrap();
    assert_eq!(lookups.asked(), [NAME, NAME]);
    assert_eq!(proxy.sent().accepted, 1);
}

#[tokio::test]
async fn a_change_of_the_route_between_two_pages_reaches_page_2() {
    let authority = Authority::new();
    let way = Way::new(Routes::direct(), None);
    // The feed changes the route while it serves page 1, as a revision can.
    let change: Arc<Mutex<Option<Routes>>> = Arc::default();
    let script = {
        let (way, change) = (way.clone(), Arc::clone(&change));
        move |asked: &Asked| {
            if asked.page == 1 {
                if let Some(routes) = change.lock().unwrap().take() {
                    way.set_routes(routes);
                }
                return Reply::Bytes(json(&full_page()));
            }
            Reply::Bytes(json(&releases(&["v1.2.0"])))
        }
    };
    let fake = FakeFeed::start(&authority, NAME, script).await;
    let proxy = Proxy::socks5(&[(NAME, fake.address())], Act::Tunnel).await;
    *change.lock().unwrap() = Some(through(ProxyKind::Socks5, proxy.address(), None));
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let found = feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await
        .unwrap();
    assert_eq!(versions(&found), ["1.2.0"]);
    assert_eq!(fake.pages(), [1, 2]);
    assert_eq!(lookups.asked(), [NAME], "page 2 looked the name up");
    assert_eq!(lookups.opened(), [fake.address(), proxy.address()]);
    assert_eq!(proxy.sent().connects, [format!("{NAME}:{}", fake.port())]);
}

#[tokio::test]
async fn a_user_with_no_password_sends_an_empty_basic_and_fails_socks5() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let map = [(NAME, fake.address())];
    // HTTP: Basic with an empty password.
    let http = Proxy::http(&map, Act::Tunnel).await;
    let lookups = Lookups::new(&[]);
    let way = Way::new(through(ProxyKind::Http, http.address(), Some(USER)), None);
    feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await
        .unwrap();
    assert!(
        http.sent().heads[0]
            .to_ascii_lowercase()
            .contains(&basic(USER, "").to_ascii_lowercase())
    );
    // SOCKS5: refused before any socket.
    let socks = Proxy::socks5(&map, Act::Tunnel).await;
    let way = Way::new(
        through(ProxyKind::Socks5, socks.address(), Some(USER)),
        None,
    );
    let failure = feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
    assert!(failure.message().contains("needs a password"), "{failure}");
    assert_eq!(socks.sent().accepted, 0);
    assert_eq!(http.sent().accepted, 1);
    assert_eq!(fake.accepted(), 1, "a page went direct");
}

#[tokio::test]
async fn an_unreadable_password_fails_both_kinds_before_any_socket() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let map = [(NAME, fake.address())];
    let http = Proxy::http(&map, Act::Tunnel).await;
    let socks = Proxy::socks5(&map, Act::Tunnel).await;
    for (kind, address) in [
        (ProxyKind::Http, http.address()),
        (ProxyKind::Socks5, socks.address()),
    ] {
        let lookups = Lookups::new(&[(NAME, loopback())]);
        let way = Way::new(
            through(kind, address, Some(USER)),
            Some(Credential::Unreadable),
        );
        let failure = feed_of(&authority, &fake, &lookups)
            .check(&way, wall, Gate::Open)
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
        assert!(failure.message().contains("unreadable"), "{failure}");
        assert!(lookups.opened().is_empty() && lookups.asked().is_empty());
    }
    assert_eq!((http.sent().accepted, socks.sent().accepted), (0, 0));
    assert_eq!(fake.accepted(), 0, "a page went direct");
}

/// What a check of two pages left: its result, and the fakes and the way that it used.
struct TwoPages {
    found: Result<Vec<Release>, Failure>,
    proxy: Proxy,
    fake: FakeFeed,
    lookups: Arc<Lookups>,
    way: Way,
}

/// A check of two pages through a proxy of `kind` with a user, where the feed sets `then` as the
/// password while it serves page 1.
async fn two_pages(kind: ProxyKind, then: Option<Credential>) -> TwoPages {
    let authority = Authority::new();
    let way = Way::new(Routes::direct(), password(SECRET));
    let script = {
        let way = way.clone();
        let then = Mutex::new(Some(then));
        move |asked: &Asked| {
            if asked.page == 1 {
                if let Some(next) = then.lock().unwrap().take() {
                    way.set_password(next);
                }
                return Reply::Bytes(json(&full_page()));
            }
            Reply::Bytes(json(&releases(&["v1.2.0"])))
        }
    };
    let fake = FakeFeed::start(&authority, NAME, script).await;
    let map = [(NAME, fake.address())];
    let proxy = match kind {
        ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel).await,
        ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
    };
    way.set_routes(through(kind, proxy.address(), Some(USER)));
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let found = feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await;
    TwoPages {
        found,
        proxy,
        fake,
        lookups,
        way,
    }
}

#[tokio::test]
async fn each_page_reads_the_password_of_now() {
    const NEW: &str = "pw-marker-new-77e0";
    // A new password: page 2 sends it.
    let socks = two_pages(ProxyKind::Socks5, password(NEW)).await;
    socks.found.unwrap();
    let logins: Vec<Vec<u8>> = socks
        .proxy
        .sent()
        .logins
        .into_iter()
        .map(|(_, pw)| pw)
        .collect();
    assert_eq!(logins, [SECRET.as_bytes(), NEW.as_bytes()]);
    let http = two_pages(ProxyKind::Http, password(NEW)).await;
    http.found.unwrap();
    let heads = http.proxy.sent().heads;
    assert!(heads[0].contains(&token(USER, SECRET)) && heads[1].contains(&token(USER, NEW)));
    // A clear: HTTP sends an empty password, and SOCKS5 fails before the socket of page 2.
    let http = two_pages(ProxyKind::Http, None).await;
    http.found.unwrap();
    assert!(http.proxy.sent().heads[1].contains(&token(USER, "")));
    let socks = two_pages(ProxyKind::Socks5, None).await;
    let failure = socks.found.unwrap_err();
    assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
    assert_eq!(
        (socks.proxy.sent().accepted, socks.fake.pages()),
        (1, vec![1])
    );
    assert!(socks.lookups.asked().is_empty());
    assert_no_credential(&format!("{failure} {failure:?} {:?}", socks.way));
    // Unreadable: both fail before the socket of page 2, and nothing goes direct.
    for kind in [ProxyKind::Http, ProxyKind::Socks5] {
        let run = two_pages(kind, Some(Credential::Unreadable)).await;
        let failure = run.found.unwrap_err();
        assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
        assert!(failure.message().contains("unreadable"), "{failure}");
        assert_eq!((run.proxy.sent().accepted, run.fake.accepted()), (1, 1));
        assert!(run.lookups.asked().is_empty());
        assert_eq!(run.lookups.opened(), [run.proxy.address()]);
        assert_no_credential(&format!("{failure} {failure:?} {:?}", run.way));
    }
}

#[tokio::test]
async fn each_answer_of_the_feed_has_its_reason() {
    let found =
        direct_check(|_: &Asked| Reply::Bytes(json(&releases(&["v1.2.0", "v1.1.0"])))).await;
    assert_eq!(versions(&found.unwrap()), ["1.2.0", "1.1.0"]);
    let found = direct_check(|_: &Asked| Reply::Bytes(json("[]"))).await;
    assert_eq!(found.unwrap(), Vec::<Release>::new());
    let cases: Vec<(Vec<u8>, Reason)> = vec![
        (answer("404 Not Found", &[], b"{}"), Reason::Unavailable),
        (
            answer(
                "301 Moved Permanently",
                &[("location", "https://elsewhere.invalid/")],
                b"",
            ),
            Reason::Unavailable,
        ),
        (
            answer(
                "403 Forbidden",
                &[
                    ("x-ratelimit-remaining", "0"),
                    ("x-ratelimit-reset", "1700000600"),
                ],
                b"",
            ),
            Reason::Limit {
                named: Some(Duration::from_secs(600)),
            },
        ),
        (
            answer("403 Forbidden", &[("x-ratelimit-remaining", "12")], b""),
            Reason::Status,
        ),
        (
            answer("429 Too Many Requests", &[("retry-after", "60")], b""),
            Reason::Limit {
                named: Some(Duration::from_secs(60)),
            },
        ),
        (
            answer("500 Internal Server Error", &[], b"marker-500-body"),
            Reason::Status,
        ),
        (
            answer("200 OK", &[("content-type", "text/html")], b"<html>"),
            Reason::Body,
        ),
        (json(r#"{"message": "Not Found"}"#), Reason::Body),
    ];
    for (reply, reason) in cases {
        let shown = String::from_utf8_lossy(&reply).into_owned();
        let failure = direct_check(move |_: &Asked| Reply::Bytes(reply.clone()))
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), reason, "{shown}: {failure}");
        assert!(!failure.message().contains("marker"), "{failure}");
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let authority = Authority::new();
    let elsewhere = one_release(&authority).await;
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let location = format!("https://{NAME}:{}/elsewhere", elsewhere.port());
        let reply = answer(status, &[("location", &location)], b"");
        let failure = direct_check(move |_: &Asked| Reply::Bytes(reply.clone()))
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Unavailable, "{failure}");
        assert!(!failure.message().contains("elsewhere"), "{failure}");
    }
    assert_eq!(elsewhere.accepted(), 0);
}

#[tokio::test]
async fn a_head_reads_up_to_64_kib_and_one_past_it_is_status() {
    // A head of about 60 KiB reads.
    let fits = "x".repeat(60 * 1024);
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-long: {fits}\r\ncontent-length: 2\r\n\r\n[]"
    );
    let found = direct_check(move |_: &Asked| Reply::Bytes(head.clone().into_bytes())).await;
    assert_eq!(found.unwrap(), Vec::<Release>::new());
    // A head of 70 KiB does not.
    let long = "x".repeat(70 * 1024);
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-long: {long}\r\ncontent-length: 2\r\n\r\n[]"
    );
    let whole = head.clone().into_bytes();
    let failure = direct_check(move |_: &Asked| Reply::Bytes(whole.clone()))
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Status, "{failure}");
    assert!(failure.message().contains("64 KiB"), "{failure}");
    // The same head in pieces of 1 KiB, and after an informational answer.
    let pieces: Vec<Vec<u8>> = head.as_bytes().chunks(1024).map(<[u8]>::to_vec).collect();
    let failure = direct_check(move |_: &Asked| Reply::Pieces(pieces.clone()))
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Status, "{failure}");
    let early = [
        b"HTTP/1.1 103 Early Hints\r\nlink: </x>; rel=preload\r\n\r\n".to_vec(),
        head.into_bytes(),
    ];
    let failure = direct_check(move |_: &Asked| Reply::Pieces(early.to_vec()))
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Status, "{failure}");
    // A head that is not HTTP at all.
    let failure = direct_check(|_: &Asked| Reply::Bytes(b"SSH-2.0-marker\r\n\r\n".to_vec()))
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Status, "{failure}");
    assert!(!failure.message().contains("marker"), "{failure}");
}

/// A JSON page of one release padded with an ignored field to exactly `length` bytes.
fn padded(length: usize) -> String {
    let empty = r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"x":""}]"#;
    let pad = "a".repeat(length - empty.len());
    format!(r#"[{{"tag_name":"v1.0.0","draft":false,"prerelease":false,"x":"{pad}"}}]"#)
}

#[tokio::test]
async fn a_body_is_held_to_4_mib() {
    let bound = 4 * 1024 * 1024;
    let page = padded(bound);
    assert_eq!(page.len(), bound);
    let reply = json(&page);
    let found = direct_check(move |_: &Asked| Reply::Bytes(reply.clone()))
        .await
        .unwrap();
    assert_eq!(versions(&found), ["1.0.0"]);
    let reply = json(&padded(bound + 1));
    let failure = direct_check(move |_: &Asked| Reply::Bytes(reply.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (failure.reason(), failure.message().contains("4 MiB")),
        (Reason::Body, true)
    );
    // A chunked body with no length, of 64 MiB: the check stops reading, so the feed cannot write it all.
    let authority = Authority::new();
    let head =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    let fake = FakeFeed::start(&authority, NAME, move |_: &Asked| Reply::Flood {
        head: head.clone(),
        total: 64 * 1024 * 1024,
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let failure = feed_of(&authority, &fake, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Body, "{failure}");
    for _ in 0..100 {
        if fake.flooded().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fake.flooded(), Some(false));
}

#[tokio::test]
async fn a_length_past_the_bound_in_a_list_is_body_before_any_byte() {
    // hyper takes a list of lengths that agree. The feed then sends a part and stalls, so a check
    // that polled the body would end at the timeout and not at once (review UF-001).
    for lengths in ["5000000, 5000000", "5000000,5000000"] {
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {lengths}\r\n\r\n[{{"
        );
        let failure = direct_check(move |_: &Asked| Reply::StallAfter(head.clone().into_bytes()))
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Body, "{failure}");
        assert!(failure.message().contains("4 MiB"), "{failure}");
    }
}

#[tokio::test]
async fn a_body_that_ends_early_is_body() {
    let reply =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n[{"
            .to_vec();
    let failure = direct_check(move |_: &Asked| Reply::Bytes(reply.clone()))
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Body, "{failure}");
}

#[tokio::test]
async fn a_page_shaped_like_a_real_one_reads_within_the_bound() {
    let notes = "Fixes and changes. ".repeat(330);
    let asset = |at: usize| {
        format!(
            r#"{{"url":"https://api.invalid/assets/{at}","id":{at},"name":"tadoru-{at}.tar.gz","label":null,"content_type":"application/gzip","state":"uploaded","size":12345678,"download_count":42,"uploader":{{"login":"maintainer","id":1,"node_id":"MDQ6VXNlcjE=","avatar_url":"https://avatars.invalid/u/1?v=4","gravatar_id":"","url":"https://api.invalid/users/maintainer","html_url":"https://github.invalid/maintainer","followers_url":"https://api.invalid/users/maintainer/followers","following_url":"https://api.invalid/users/maintainer/following{{/other_user}}","gists_url":"https://api.invalid/users/maintainer/gists{{/gist_id}}","starred_url":"https://api.invalid/users/maintainer/starred{{/owner}}{{/repo}}","subscriptions_url":"https://api.invalid/users/maintainer/subscriptions","organizations_url":"https://api.invalid/users/maintainer/orgs","repos_url":"https://api.invalid/users/maintainer/repos","events_url":"https://api.invalid/users/maintainer/events{{/privacy}}","received_events_url":"https://api.invalid/users/maintainer/received_events","type":"User","user_view_type":"public","site_admin":false}},"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","browser_download_url":"https://github.invalid/d/{at}"}}"#
        )
    };
    let entries: Vec<String> = (0..30)
        .map(|at| {
            let assets: Vec<String> = (0..20).map(|n| asset(at * 20 + n)).collect();
            format!(
                r#"{{"url":"x","html_url":"https://github.invalid/r/{at}","id":{at},"tag_name":"v1.{at}.0","name":"Release {at}","draft":false,"prerelease":{},"created_at":"2026-01-01T00:00:00Z","published_at":"2026-01-01T00:00:00Z","assets":[{}],"body":"{notes}","reactions":{{"total_count":3,"+1":3}}}}"#,
                at % 7 == 0,
                assets.join(",")
            )
        })
        .collect();
    let page = format!("[{}]", entries.join(","));
    assert!(
        page.len() > 900 * 1024 && page.len() < 4 * 1024 * 1024,
        "{}",
        page.len()
    );
    let reply = json(&page);
    // A full page asks for page 2, which is empty.
    let script = move |asked: &Asked| match asked.page {
        1 => Reply::Bytes(reply.clone()),
        _ => Reply::Bytes(json("[]")),
    };
    let found = direct_check(script).await.unwrap();
    assert_eq!(found.len(), 30);
    assert_eq!(
        found.iter().filter(|release| release.prerelease()).count(),
        5
    );
}

#[tokio::test]
async fn the_pages_stop_short_and_never_pass_5() {
    let authority = Authority::new();
    let script = |asked: &Asked| match asked.page {
        1 => Reply::Bytes(json(&full_page())),
        _ => Reply::Bytes(json(&releases(&["v1.2.0"]))),
    };
    let fake = FakeFeed::start(&authority, NAME, script).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let found = feed_of(&authority, &fake, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap();
    assert_eq!(versions(&found), ["1.2.0"]);
    assert_eq!(fake.pages(), [1, 2]);
    let full = FakeFeed::start(&authority, NAME, |_: &Asked| {
        Reply::Bytes(json(&full_page()))
    })
    .await;
    let found = feed_of(&authority, &full, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap();
    assert!(found.is_empty());
    assert_eq!(full.pages(), [1, 2, 3, 4, 5]);
}

#[tokio::test]
async fn the_request_tells_its_agent_and_nothing_more() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let proxy = Proxy::http(&[(NAME, fake.address())], Act::Tunnel).await;
    let lookups = Lookups::new(&[]);
    let way = Way::new(
        through(ProxyKind::Http, proxy.address(), Some(USER)),
        password(SECRET),
    );
    feed_of(&authority, &fake, &lookups)
        .check(&way, wall, Gate::Open)
        .await
        .unwrap();
    let head = fake.asked()[0].head.clone();
    let mut lines = head.trim_end().split("\r\n");
    assert_eq!(
        lines.next(),
        Some(format!("GET {PATH}?per_page=30&page=1 HTTP/1.1").as_str())
    );
    let mut headers: Vec<String> = lines.map(str::to_ascii_lowercase).collect();
    headers.sort();
    let mut want = vec![
        String::from("accept: application/vnd.github+json"),
        format!("host: {NAME}:{}", fake.port()),
        format!("user-agent: tadoru/{}", crate::RELEASE_VERSION).to_ascii_lowercase(),
        String::from("x-github-api-version: 2022-11-28"),
    ];
    want.sort();
    assert_eq!(headers, want);
}

#[test]
fn the_feed_is_the_repository_of_the_project() {
    let repository = env!("CARGO_PKG_REPOSITORY");
    assert_eq!(
        repository.strip_prefix("https://github.com/"),
        Some(format!("{OWNER}/{REPOSITORY}").as_str())
    );
    let version = Version::parse_tag("v1.3.0-rc.1").unwrap();
    assert_eq!(
        link(&version),
        "https://github.com/bitcldr/tadoru/releases/tag/v1.3.0-rc.1"
    );
}

#[test]
fn the_feed_of_the_project_asks_github() {
    let feed = Feed::github(tokio_rustls::rustls::RootCertStore::empty());
    let request = feed.request(2).unwrap();
    assert_eq!(
        request.uri(),
        "/repos/bitcldr/tadoru/releases?per_page=30&page=2"
    );
    assert_eq!(request.headers()["host"], "api.github.com");
    assert!(request.headers().get("authorization").is_none());
}

#[tokio::test]
async fn a_certificate_that_does_not_name_the_feed_is_tls() {
    let authority = Authority::new();
    // A loopback answer of the lookup, whose server holds the leaf of another name.
    let other = FakeFeed::start(&authority, "other.invalid", |_: &Asked| {
        Reply::Bytes(json("[]"))
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let failure = feed_of(&authority, &other, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Tls, "{failure}");
    assert!(
        failure.message().contains("does not name the feed"),
        "{failure}"
    );
    assert!(other.asked().is_empty());
    // A leaf of an authority that the roots do not hold.
    let stranger = Authority::new();
    let fake = FakeFeed::start(&stranger, NAME, |_: &Asked| Reply::Bytes(json("[]"))).await;
    let failure = feed_of(&authority, &fake, &lookups)
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Tls, "{failure}");
    assert!(failure.message().contains("authority"), "{failure}");
}

#[tokio::test]
async fn a_route_that_the_selector_refuses_is_proxy() {
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let lookups = Lookups::new(&[("feed.onion", loopback())]);
    let feed = Feed::test(
        "feed.onion",
        fake.port(),
        PATH,
        authority.roots(),
        lookups.net(),
    );
    let failure = feed
        .check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Proxy, "{failure}");
    assert!(failure.message().contains("onion"), "{failure}");
    assert!(lookups.asked().is_empty() && lookups.opened().is_empty());
}

/// A gate whose epoch moved refuses the open of the socket to a proxy of each kind, and the check
/// fails as stopped, which shows nowhere. Break: drop the arm of `Stopped` in `proxied`, and the
/// reason is `proxy`.
#[tokio::test]
async fn a_stopped_gate_opens_no_socket_to_a_proxy() {
    let slot = api::info::UpdateSlot::new();
    let epoch = slot.start(tadoru_core::Prereleases::Skip);
    slot.stop();
    let gate = Gate::Task { slot: &slot, epoch };
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let map = [(NAME, fake.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel).await,
            ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
        };
        let lookups = Lookups::new(&[]);
        let way = Way::new(through(kind, proxy.address(), None), None);
        let failure = feed_of(&authority, &fake, &lookups)
            .check(&way, wall, gate)
            .await
            .unwrap_err();
        assert_eq!(failure.reason(), Reason::Stopped, "{kind:?}: {failure:?}");
        assert!(lookups.opened().is_empty(), "{kind:?}");
        assert_eq!(proxy.sent().accepted, 0, "{kind:?}");
    }
    assert_eq!(fake.accepted(), 0);
}

/// A stop while the first address of a direct page hangs: once its share of time runs out, the
/// gate refuses the open of the second address, and the check fails as stopped. Break: drop the arm
/// of `Stopped` in `Feed::direct`, and the reason is `connect`.
#[tokio::test(start_paused = true)]
async fn a_stop_between_two_addresses_opens_no_second_socket() {
    let slot = api::info::UpdateSlot::new();
    let epoch = slot.start(tadoru_core::Prereleases::Skip);
    let gate = Gate::Task { slot: &slot, epoch };
    let authority = Authority::new();
    let fake = one_release(&authority).await;
    let hanging = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let lookups = Lookups::hanging(&[(NAME, hanging), (NAME, loopback())], &[hanging]);
    let feed = feed_of(&authority, &fake, &lookups);
    let way = Way::new(Routes::direct(), None);
    let stop = async {
        lookups.sockets(1, Duration::from_secs(1)).await;
        slot.stop();
    };
    let (checked, ()) = tokio::join!(feed.check(&way, wall, gate), stop);
    let failure = checked.unwrap_err();
    assert_eq!(failure.reason(), Reason::Stopped, "{failure:?}");
    assert_eq!(lookups.opened(), [SocketAddr::new(hanging, fake.port())]);
    assert_eq!(fake.accepted(), 0);
}
