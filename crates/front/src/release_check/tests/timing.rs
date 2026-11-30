//! The bounds of time of the check, on a clock that the test pauses once the check waits at the
//! step that the test names. Nothing can come on the socket then, so the clock can only run to the
//! deadline of the check. Each test resumes the clock before it waits for the close at a fake.

use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::*;
use crate::release_check::Reason;
use crate::release_check::testing::{Act, BOUND, Proxy, answer, full_page, json};

/// The check of `feed` on `way`, in a task of its own, and the time of its start.
fn spawned(feed: Feed, way: Way) -> (JoinHandle<Result<Vec<Release>, Failure>>, Instant) {
    let started = Instant::now();
    let check = tokio::spawn(async move { feed.check(&way, wall, Gate::Open).await });
    (check, started)
}

/// The failure of `check` once the clock is paused, and the time from `started` to its end.
async fn timed_out(
    check: JoinHandle<Result<Vec<Release>, Failure>>,
    started: Instant,
) -> (Failure, Duration) {
    tokio::time::pause();
    // A bound past every bound of the check, so a check with no deadline fails here and never
    // hangs the test: with nothing else due, the paused clock runs to it.
    let failure = tokio::time::timeout(Duration::from_secs(900), check)
        .await
        .expect("the check did not end")
        .unwrap()
        .unwrap_err();
    let spent = started.elapsed();
    tokio::time::resume();
    assert_eq!(failure.reason(), Reason::Timeout, "{failure}");
    (failure, spent)
}

fn assert_near(spent: Duration, bound: u64) {
    let bound = Duration::from_secs(bound);
    assert!(
        spent >= bound && spent < bound + Duration::from_secs(1),
        "{spent:?}"
    );
}

#[tokio::test]
async fn a_page_that_stalls_ends_at_30_seconds() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Held(json("[]"))).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let (check, started) = spawned(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    );
    fake.arrived().await;
    let (failure, spent) = timed_out(check, started).await;
    assert_near(spent, 30);
    assert!(
        failure
            .message()
            .contains("page 1 took longer than its 30 seconds"),
        "{failure}"
    );
}

#[tokio::test]
async fn the_check_ends_at_2_minutes() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| {
        Reply::Held(json(&full_page()))
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let (check, started) = spawned(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    );
    // Each of pages 1 to 4 takes 25 seconds of the clock, and its answer then goes. The 5 seconds
    // left of each page are far more than the real time of the answer.
    for _ in 1..=4 {
        fake.arrived().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(25)).await;
        tokio::time::resume();
        fake.release();
    }
    // Page 5 starts at about 100 seconds, so its own 30 seconds end after the 2 minutes.
    fake.arrived().await;
    let (failure, spent) = timed_out(check, started).await;
    assert_near(spent, 120);
    assert!(
        failure.message().contains("120 seconds, during page 5"),
        "{failure}"
    );
    assert_eq!(fake.pages(), [1, 2, 3, 4, 5]);
}

#[tokio::test]
async fn a_proxy_that_stalls_in_its_handshake_is_timeout() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(json("[]"))).await;
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let map = [(NAME, fake.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Stall).await,
            ProxyKind::Http => Proxy::http(&map, Act::Stall).await,
        };
        let lookups = Lookups::new(&[]);
        let way = Way::new(through(kind, proxy.address(), None), None);
        let (check, started) = spawned(feed_of(&authority, &fake, &lookups), way);
        proxy.stalled().await;
        let (_, spent) = timed_out(check, started).await;
        assert_near(spent, 30);
    }
    assert_eq!(fake.accepted(), 0);
}

#[tokio::test]
async fn a_stall_at_any_step_of_a_direct_page_ends_at_30_seconds() {
    let authority = Authority::new();
    // TLS: the feed accepts, and says nothing.
    let silent = FakeFeed::silent().await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let (check, started) = spawned(
        feed_of(&authority, &silent, &lookups),
        Way::new(Routes::direct(), None),
    );
    silent.arrived().await;
    let (_, spent) = timed_out(check, started).await;
    assert_near(spent, 30);
    silent.closed().await;
    // The body: the head and a part of the body, then nothing.
    let part = answer("200 OK", &[("content-type", "application/json")], b"");
    let part = String::from_utf8(part)
        .unwrap()
        .replace("content-length: 0", "content-length: 1000");
    let part = [part.into_bytes(), b"[{\"tag_name\":".to_vec()].concat();
    let fake = FakeFeed::start(&authority, NAME, move |_: &Asked| {
        Reply::StallAfter(part.clone())
    })
    .await;
    let (check, started) = spawned(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    );
    fake.arrived().await;
    let (_, spent) = timed_out(check, started).await;
    assert_near(spent, 30);
    fake.closed().await;
    // The lookup: a fixture that never answers. Nothing of it is read, and no socket opens.
    let stalling = Lookups::stalling(NAME);
    let (check, started) = spawned(
        feed_of(&authority, &fake, &stalling),
        Way::new(Routes::direct(), None),
    );
    stalling.stalled().await;
    let (_, spent) = timed_out(check, started).await;
    assert_near(spent, 30);
    assert!(stalling.opened().is_empty());
}

#[tokio::test]
async fn a_dead_first_address_gives_way_to_the_next_after_10_seconds() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| {
        Reply::Bytes(json(&crate::release_check::testing::releases(&["v1.2.0"])))
    })
    .await;
    // The first address never answers its socket, as on a broken path of IPv6.
    let dead: IpAddr = "2001:db8::1".parse().unwrap();
    let lookups = Lookups::hanging(&[(NAME, dead), (NAME, loopback())], &[dead]);
    let (check, started) = spawned(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    );
    lookups.sockets(1, BOUND).await;
    // Nothing comes on the dead socket, so the paused clock runs to the end of its share, and the
    // second socket opens. The clock runs again before the real connection.
    tokio::time::pause();
    lookups.sockets(2, Duration::from_secs(25)).await;
    tokio::time::resume();
    let found = tokio::time::timeout(BOUND, check)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(versions(&found), ["1.2.0"]);
    assert_eq!(
        lookups.opened(),
        [SocketAddr::new(dead, fake.port()), fake.address()]
    );
    let spent = started.elapsed();
    assert!(
        spent >= Duration::from_secs(10) && spent < Duration::from_secs(30),
        "{spent:?}"
    );
}
