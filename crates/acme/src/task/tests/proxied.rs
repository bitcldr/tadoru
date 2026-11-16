//! The renewal task through the proxy (`11-console-parity/08-outbound-proxy.md`, task 9): the
//! renewal information takes the route of its own host, a proxy that is down or refuses makes the
//! order wait with no direct request, and a refused tunnel to a challenge counts as a POST that
//! never left.

use std::net::SocketAddr;

use tadoru_core::{Proxy, ProxyKind, RequestKind, Routes};

use super::*;
use crate::client::Way;
use crate::testing::{FakeProxy, Lookups, Silent, proxied_way, proxy::Act};

/// The task of `base` with a client through `way`, with the lookups of `lookups`.
fn through(base: Task, authority: &Authority, way: Way, lookups: &Arc<Lookups>) -> Task {
    Task {
        client: authority.client_through(way, lookups),
        ..base
    }
}

/// [`through`], with a timeout of each request of `timeout`.
fn timed(
    base: Task,
    authority: &Authority,
    way: Way,
    lookups: &Arc<Lookups>,
    timeout: Duration,
) -> Task {
    Task {
        client: authority.client_through(way, lookups).with_timeout(timeout),
        ..base
    }
}

/// The directory and the renewal information on another host are each a tunnel to its host as a
/// name, and nothing is looked up.
#[tokio::test]
async fn the_renewal_information_goes_through_the_proxy() {
    let authority = Authority::named("ca.invalid", Vec::new()).await;
    let mut index = canned(
        200,
        json!({ "renewalInfo": authority.url_on("cert.invalid", "/renewal-info/") }),
    );
    index.headers.clear();
    let info = canned(
        200,
        json!({ "suggestedWindow": {
            "start": "2026-01-10T00:00:00Z", "end": "2026-01-12T00:00:00Z" } }),
    );
    *authority.answers.lock().unwrap() = vec![index, info];
    let proxy = FakeProxy::to(ProxyKind::Http, &authority, &["ca.invalid", "cert.invalid"]).await;
    let lookups = Lookups::new(&[]);
    let dir = tempfile::tempdir().unwrap();
    let wall = Arc::new(AtomicI64::new(JANUARY));
    let (base, _fixture) = task(&authority, dir.path(), &wall);
    let task = through(base, &authority, proxied_way(&proxy, &[]), &lookups);
    let window = task
        .renewal_info(&authority.url("/dir"), "id-1")
        .await
        .unwrap();
    assert!(window.is_some());
    let port = authority.port();
    assert_eq!(
        proxy.tunnels(),
        [format!("ca.invalid:{port}"), format!("cert.invalid:{port}")]
    );
    assert_eq!(authority.seen()[1].path, "/renewal-info/id-1");
    assert!(lookups.asked().is_empty());
}

/// A proxy that is down, and a proxy that refuses the tunnel: the turn fails the order, reports
/// the proxy and the destination, and waits the first backoff. The next turn inside the wait sends
/// nothing. The authority saw no request, nothing was looked up, and every socket went to the
/// proxy. Break: go direct after a refusal of the proxy.
#[tokio::test]
async fn a_proxy_that_is_down_makes_the_order_wait() {
    let closed = {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        listener.local_addr().unwrap()
    };
    for down in [true, false] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        let refusing = FakeProxy::to(ProxyKind::Socks5, &authority, &[]).await;
        let at: SocketAddr = match down {
            true => closed,
            false => refusing.address(),
        };
        let proxy = Proxy::new(ProxyKind::Socks5, at).unwrap();
        let routes = Routes::new(Some(proxy), vec![RequestKind::Acme], Vec::new(), None).unwrap();
        // The lookup fixture resolves the authority, so a request that went direct would reach it.
        let lookups = Lookups::new(&[("ca.invalid", std::net::IpAddr::from([127, 0, 0, 1]))]);
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (base, fixture) = task(&authority, dir.path(), &wall);
        let task = through(base, &authority, Way::new(routes, None), &lookups);
        let mut state = State::default();
        let wake = task.turn(&mut state).await;
        assert_eq!(wake, now + secs(FIRST_BACKOFF), "{down}");
        let events = fixture.events.lock().unwrap().clone();
        let Event::Failed { problem, .. } = &events[0] else {
            panic!("{events:?}");
        };
        let destination = format!("ca.invalid:{}", authority.port());
        assert!(problem.contains(&destination), "{problem}");
        assert!(
            problem.contains(&format!("through the proxy {proxy}")),
            "{problem}"
        );
        let sockets = lookups.opened();
        wall.store(now + 1800, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, now + secs(FIRST_BACKOFF));
        assert_eq!(lookups.opened(), sockets, "the wait opened a socket");
        assert!(authority.seen().is_empty(), "{down}");
        assert!(lookups.asked().is_empty(), "{down}");
        assert!(
            !sockets.is_empty() && sockets.iter().all(|socket| *socket == at),
            "{sockets:?}"
        );
    }
}

/// A DNS-01 order whose challenge is on a host that the proxy refuses: the records went in and came
/// out, the tunnel was asked for and refused, and the order waits the first backoff, not the three
/// hours of the zone, because no POST of the challenge left. The control: an authority that
/// answers the challenge with a 403 got it, so the order waits the three hours. Break: a refusal of
/// the proxy that counts as a request that may have left.
#[tokio::test]
async fn a_refused_tunnel_to_a_challenge_keeps_the_backoff() {
    for refused in [true, false] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        let mut answered = crate::testing::dns01_answers(&authority);
        for (at, index) in [(4, 1), (5, 2)] {
            let mut body: Value = serde_json::from_slice(&answered[at].body).unwrap();
            body["challenges"][0]["url"] =
                json!(authority.url_on("chall.invalid", &format!("/chall/{index}")));
            answered[at].body = body.to_string().into_bytes();
        }
        if !refused {
            answered[6] = canned(
                403,
                json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
            );
        }
        *authority.answers.lock().unwrap() = answered;
        let proxy = FakeProxy::to(
            ProxyKind::Socks5,
            &authority,
            &["ca.invalid", "chall.invalid"],
        )
        .await;
        if refused {
            proxy.refuse("chall.invalid");
        }
        let lookups = Lookups::new(&[]);
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (base, fake) = dns01_task(&authority, dir.path(), &wall, true);
        fake.lock().unwrap().negative_ttl = Duration::from_secs(3 * 3_600);
        let task = through(base, &authority, proxied_way(&proxy, &[]), &lookups);
        let mut state = State::default();
        task.turn(&mut state).await;
        let kinds: Vec<String> = requests(&fake).into_iter().map(|(kind, _)| kind).collect();
        assert_eq!(kinds, ["add", "add", "remove", "remove"], "{refused}");
        let challenge = format!("chall.invalid:{}", authority.port());
        assert!(
            proxy.tunnels().contains(&challenge),
            "{:?}",
            proxy.tunnels()
        );
        let posted = authority
            .seen()
            .iter()
            .any(|seen| seen.path.starts_with("/chall/"));
        assert_eq!(posted, !refused);
        let waits = match refused {
            true => secs(FIRST_BACKOFF),
            false => 3 * 3_600,
        };
        assert_eq!(state.retry_at, Some(now + waits), "{refused}");
        assert!(lookups.asked().is_empty());
    }
}

/// A proxy that takes the socket and never answers its handshake: the turn fails the order with
/// the timeout through the proxy, and waits the first backoff. The next turn inside the wait opens
/// no socket. Nothing was looked up, and every socket went to the proxy. The stall waits for no
/// answer, so the short timeout decides alone. Breaks: a timeout that drops the proxy, or one that
/// reads as a refusal of the proxy.
#[tokio::test]
async fn a_stalled_proxy_makes_the_order_wait() {
    let authority = Authority::named("ca.invalid", Vec::new()).await;
    *authority.answers.lock().unwrap() = answers(&authority, "http-01");
    let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &["ca.invalid"]).await;
    proxy.act(Act::Stall);
    let lookups = Lookups::new(&[("ca.invalid", std::net::IpAddr::from([127, 0, 0, 1]))]);
    let dir = tempfile::tempdir().unwrap();
    let now = JANUARY + DAY;
    let wall = Arc::new(AtomicI64::new(now));
    let (base, fixture) = task(&authority, dir.path(), &wall);
    let way = proxied_way(&proxy, &[]);
    let task = timed(base, &authority, way, &lookups, Duration::from_millis(300));
    let mut state = State::default();
    assert_eq!(task.turn(&mut state).await, now + secs(FIRST_BACKOFF));
    let events = fixture.events.lock().unwrap().clone();
    let Event::Failed { problem, .. } = &events[0] else {
        panic!("{events:?}");
    };
    assert!(problem.contains("did not answer within"), "{problem}");
    assert!(
        problem.contains(&format!("through the proxy {}", proxy.proxy())),
        "{problem}"
    );
    let sockets = lookups.opened();
    assert_eq!(sockets, [proxy.address()]);
    wall.store(now + 1800, Ordering::SeqCst);
    assert_eq!(task.turn(&mut state).await, now + secs(FIRST_BACKOFF));
    assert_eq!(lookups.opened(), sockets, "the wait opened a socket");
    assert!(lookups.asked().is_empty());
    assert!(authority.seen().is_empty());
}

/// A DNS-01 order whose tunnel to its challenge opens, and whose peer then never answers: the
/// POST may have left, so the order waits the three hours of the zone, the counterpart of
/// [`a_refused_tunnel_to_a_challenge_keeps_the_backoff`]. The other requests have 3 seconds each,
/// and the stall waits for no answer. Break: a timeout through the proxy that counts as a request
/// that never left.
#[tokio::test]
async fn a_stalled_tunnel_to_a_challenge_waits_the_negative_lifetime() {
    let authority = Authority::named("ca.invalid", Vec::new()).await;
    let mut answered = crate::testing::dns01_answers(&authority);
    for (at, index) in [(4, 1), (5, 2)] {
        let mut body: Value = serde_json::from_slice(&answered[at].body).unwrap();
        body["challenges"][0]["url"] =
            json!(authority.url_on("chall.invalid", &format!("/chall/{index}")));
        answered[at].body = body.to_string().into_bytes();
    }
    *authority.answers.lock().unwrap() = answered;
    let silent = Silent::start().await;
    let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &["ca.invalid"]).await;
    let challenge = format!("chall.invalid:{}", authority.port());
    proxy.map(&challenge, silent.address());
    let lookups = Lookups::new(&[]);
    let dir = tempfile::tempdir().unwrap();
    let now = JANUARY + DAY;
    let wall = Arc::new(AtomicI64::new(now));
    let (base, fake) = dns01_task(&authority, dir.path(), &wall, true);
    fake.lock().unwrap().negative_ttl = Duration::from_secs(3 * 3_600);
    let way = proxied_way(&proxy, &[]);
    let task = timed(base, &authority, way, &lookups, Duration::from_secs(3));
    let mut state = State::default();
    task.turn(&mut state).await;
    let kinds: Vec<String> = requests(&fake).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(kinds, ["add", "add", "remove", "remove"]);
    assert!(
        proxy.tunnels().contains(&challenge),
        "{:?}",
        proxy.tunnels()
    );
    assert!(
        authority
            .seen()
            .iter()
            .all(|seen| !seen.path.starts_with("/chall/"))
    );
    assert_eq!(state.retry_at, Some(now + 3 * 3_600));
    assert!(lookups.asked().is_empty());
    assert!(
        lookups
            .opened()
            .iter()
            .all(|socket| *socket == proxy.address())
    );
}
