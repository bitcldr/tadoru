//! The pool keeps each route apart, and holds each setup to one deadline: 30 seconds through a
//! proxy and 5 direct (`11-console-parity/08-outbound-proxy.md`, decision 338, plan review
//! PR-P-002 and PR-P-005).

use std::sync::atomic::{AtomicUsize, Ordering};

use tadoru_core::{Proxy, ProxyKind};

use super::*;
use crate::budget::SocketBudget;
use crate::proxy::{ProxyPassword, Way};
use crate::upstream::Upstream;

/// A connection of these tests: the place in the socket budget that its socket holds.
type Held = Arc<Permit>;

const LOCAL: &str = "127.0.0.1:40000";

fn proxy(kind: ProxyKind, address: &str) -> Proxy {
    Proxy::new(kind, address.parse().unwrap()).unwrap()
}

fn through(kind: ProxyKind, address: &str, user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: proxy(kind, address),
        user: user.map(str::to_owned),
    }
}

/// The key of a DoT upstream at `192.0.2.1:853` named `dns.test` on `route`, with the stamp that
/// `handle` gives it.
fn key(route: &Route, handle: &ProxyPassword) -> Key {
    let upstream = Upstream::tls(
        ServerName::try_from("dns.test").unwrap(),
        ["192.0.2.1:853".parse().unwrap()],
    )
    .routed_for_tests(route);
    let address = &upstream.addresses()[0];
    Key::of(UpstreamProtocol::Tls, address, &Way::of(address, handle))
}

/// A setup of these tests: what [`Pool::get`] takes.
type Setup =
    std::pin::Pin<Box<dyn Future<Output = Result<(Held, SocketAddr), UpstreamError>> + Send>>;

/// A setup that takes `after` and then holds a place of `budget`, and counts itself.
fn setup(
    after: Duration,
    budget: &SocketBudget,
    count: &Arc<AtomicUsize>,
) -> impl FnOnce(Instant) -> Setup {
    let budget = budget.clone();
    let count = Arc::clone(count);
    move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let permit = budget.acquire()?;
            tokio::time::sleep(after).await;
            Ok((Arc::new(permit), LOCAL.parse().unwrap()))
        })
    }
}

fn timed_out(outcome: &Result<Pooled<Held>, PoolError>) -> bool {
    matches!(outcome, Err(PoolError::Failed(error)) if matches!(**error, UpstreamError::TimedOut { .. }))
}

/// Keys that differ by one fact of the route alone are slots of their own: the kind of the proxy,
/// its address, its port, the user, and the stamp of the password. The protocol, the raw peer, the
/// name and the path stay the same (review PR-P-005). An open connection of one key is taken by no
/// query of another: each opens its own. Break: build the key without the route in `Key::of`.
#[tokio::test(start_paused = true)]
async fn one_fact_of_the_route_makes_a_slot_of_its_own() {
    let user = Some("user");
    let handle = ProxyPassword::new(None);
    let other = ProxyPassword::new(None);
    let keys = [
        key(&Route::Direct, &handle),
        key(&through(ProxyKind::Socks5, "127.0.0.1:9050", user), &handle),
        key(&through(ProxyKind::Http, "127.0.0.1:9050", user), &handle),
        key(&through(ProxyKind::Socks5, "127.0.0.2:9050", user), &handle),
        key(&through(ProxyKind::Socks5, "127.0.0.1:9051", user), &handle),
        key(
            &through(ProxyKind::Socks5, "127.0.0.1:9050", Some("other")),
            &handle,
        ),
        key(&through(ProxyKind::Socks5, "127.0.0.1:9050", None), &handle),
        key(&through(ProxyKind::Socks5, "127.0.0.1:9050", user), &other),
    ];
    for key in &keys {
        assert_eq!(
            (&key.protocol, &key.peer, &key.name, &key.path),
            (
                &keys[0].protocol,
                &keys[0].peer,
                &keys[0].name,
                &keys[0].path
            )
        );
    }
    let pool: Pool<Held> = Pool::default();
    let budget = SocketBudget::new(keys.len());
    let count = Arc::new(AtomicUsize::new(0));
    for (n, key) in keys.iter().enumerate() {
        let opened = pool
            .get(
                key,
                Instant::now() + Duration::from_secs(1),
                setup(Duration::ZERO, &budget, &count),
            )
            .await;
        assert!(opened.is_ok(), "{key:?}: {opened:?}");
        assert_eq!(
            count.load(Ordering::SeqCst),
            n + 1,
            "{key:?} took another key's connection"
        );
    }
    // A set of the password moves the stamp of the key with a user, and a query then opens anew.
    handle.set(None);
    let moved = key(&through(ProxyKind::Socks5, "127.0.0.1:9050", user), &handle);
    assert!(!keys.contains(&moved));
    assert!(keys.iter().all(|key| pool.is_open(key)));
    assert!(!pool.is_open(&moved));
}

/// A setup of 8 seconds through a proxy opens in its slot after the query that started it gave up
/// at 2 seconds, and serves the next query with no setup of its own. The same setup direct fails
/// at its limit of 5 seconds, and the key is down: the control. Break: one limit of 5 seconds for
/// both.
#[tokio::test(start_paused = true)]
async fn a_slow_setup_through_a_proxy_opens_in_its_slot() {
    let budget = SocketBudget::new(4);
    let count = Arc::new(AtomicUsize::new(0));
    let handle = ProxyPassword::new(None);
    let proxied = key(&through(ProxyKind::Socks5, "127.0.0.1:9050", None), &handle);
    let pool: Pool<Held> = Pool::default();
    let soon = || Instant::now() + Duration::from_secs(2);
    let first = pool
        .get(
            &proxied,
            soon(),
            setup(Duration::from_secs(8), &budget, &count),
        )
        .await;
    assert!(matches!(first, Err(PoolError::Timeout)), "{first:?}");
    tokio::time::sleep(Duration::from_secs(7)).await;
    let next = pool
        .get(&proxied, soon(), setup(Duration::ZERO, &budget, &count))
        .await;
    assert!(next.is_ok(), "{next:?}");
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let direct = key(&Route::Direct, &handle);
    let first = pool
        .get(
            &direct,
            soon(),
            setup(Duration::from_secs(8), &budget, &count),
        )
        .await;
    assert!(matches!(first, Err(PoolError::Timeout)), "{first:?}");
    tokio::time::sleep(Duration::from_secs(7)).await;
    let next = pool
        .get(&direct, soon(), setup(Duration::ZERO, &budget, &count))
        .await;
    assert!(
        matches!(&next, Err(PoolError::Down(reason)) if matches!(**reason, UpstreamError::TimedOut { .. })),
        "{next:?}"
    );
}

/// A setup that never ends, and one that is first ready at its deadline, each open no slot (review
/// PR-P-002): the waiting query gets `TimedOut`, the key is down with it, and the place in the
/// budget comes back. Tokio polls the setup before its timer, so the one that is ready at the
/// deadline comes to the pool as done, and the pool refuses it. Each through a proxy at 30 seconds,
/// and direct at 5, the control. Break: take a setup that ended at its deadline in `settle` (the
/// second case opens a slot).
#[tokio::test(start_paused = true)]
async fn a_setup_at_its_deadline_opens_no_slot() {
    let handle = ProxyPassword::new(None);
    for (route, limit) in [
        (
            through(ProxyKind::Socks5, "127.0.0.1:9050", None),
            Duration::from_secs(30),
        ),
        (Route::Direct, Duration::from_secs(5)),
    ] {
        for after in [Duration::from_secs(3_600), limit] {
            let case = format!("{route:?} after {after:?}");
            let pool: Pool<Held> = Pool::default();
            let budget = SocketBudget::new(1);
            let count = Arc::new(AtomicUsize::new(0));
            let key = key(&route, &handle);
            let started = Instant::now();
            let outcome = pool
                .get(
                    &key,
                    started + Duration::from_secs(60),
                    setup(after, &budget, &count),
                )
                .await;
            assert!(timed_out(&outcome), "{case}: {outcome:?}");
            assert_eq!(Instant::now() - started, limit, "{case}");
            assert!(!pool.is_open(&key), "{case}");
            let down = pool
                .get(
                    &key,
                    Instant::now() + Duration::from_secs(1),
                    setup(Duration::ZERO, &budget, &count),
                )
                .await;
            assert!(
                matches!(&down, Err(PoolError::Down(reason)) if matches!(**reason, UpstreamError::TimedOut { .. })),
                "{case}: {down:?}"
            );
            assert!(budget.acquire().is_ok(), "{case}: the place stayed held");
        }
    }
}

/// A setup that ends just before its deadline opens its slot, the edge of the case above.
#[tokio::test(start_paused = true)]
async fn a_setup_just_before_its_deadline_opens() {
    let handle = ProxyPassword::new(None);
    let key = key(&through(ProxyKind::Socks5, "127.0.0.1:9050", None), &handle);
    let pool: Pool<Held> = Pool::default();
    let budget = SocketBudget::new(1);
    let count = Arc::new(AtomicUsize::new(0));
    let after = PROXIED_CONNECT_LIMIT - Duration::from_millis(1);
    let outcome = pool
        .get(
            &key,
            Instant::now() + Duration::from_secs(60),
            setup(after, &budget, &count),
        )
        .await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(pool.is_open(&key));
}

/// A setup that fails at or after its deadline fails with the timeout, whatever its error was, and
/// the key is down with it: no open slot, and the place in the budget comes back (review PR-X-002).
/// A shortage of sockets that comes that late counts as the timeout too, and marks the key down.
/// Through a proxy at 30 seconds, and direct at 5. The control, a setup that fails just before its
/// deadline, keeps its own error. Break: refuse only a late connection in `settle` (the late error
/// keeps its own variant).
#[tokio::test(start_paused = true)]
async fn a_failure_at_its_deadline_is_the_timeout() {
    let handle = ProxyPassword::new(None);
    let refused = || UpstreamError::Referral {
        address: tadoru_core::Destination::Address("192.0.2.1:853".parse().unwrap()),
    };
    let short = || UpstreamError::NoSocketsLeft { limit: 1 };
    for (route, limit) in [
        (
            through(ProxyKind::Socks5, "127.0.0.1:9050", None),
            PROXIED_CONNECT_LIMIT,
        ),
        (Route::Direct, CONNECT_LIMIT),
    ] {
        for (error, label) in [
            (refused as fn() -> UpstreamError, "referral"),
            (short, "no_sockets_left"),
        ] {
            for (after, late) in [(limit, true), (limit - Duration::from_millis(1), false)] {
                let case = format!("{route:?} {label} after {after:?}");
                let pool: Pool<Held> = Pool::default();
                let budget = SocketBudget::new(1);
                let key = key(&route, &handle);
                let failing = {
                    let budget = budget.clone();
                    move |_| -> Setup {
                        Box::pin(async move {
                            let _permit = budget.acquire()?;
                            tokio::time::sleep(after).await;
                            Err(error())
                        })
                    }
                };
                let outcome = pool
                    .get(&key, Instant::now() + Duration::from_secs(60), failing)
                    .await;
                let Err(PoolError::Failed(failed)) = &outcome else {
                    panic!("{case}: {outcome:?}");
                };
                let expected = if late { "timeout" } else { label };
                assert_eq!(failed.label(), expected, "{case}");
                assert!(!pool.is_open(&key), "{case}");
                assert!(budget.acquire().is_ok(), "{case}: the place stayed held");
                let next = pool
                    .get(
                        &key,
                        Instant::now() + Duration::from_secs(1),
                        setup(Duration::ZERO, &budget, &Arc::new(AtomicUsize::new(0))),
                    )
                    .await;
                match (&next, late || label != "no_sockets_left") {
                    (Err(PoolError::Down(reason)), true) => {
                        assert_eq!(reason.label(), expected, "{case}");
                    }
                    // A shortage in time marks no key down, so the next query connects.
                    (Ok(_), false) => {}
                    (other, _) => panic!("{case}: {other:?}"),
                }
            }
        }
    }
}

/// A set of written warnings holds its bound: past it the set empties, and a key warns again once.
/// Break: drop the bound in `first_warning` (the set holds every key).
#[test]
fn the_warnings_hold_their_bound() {
    let handle = ProxyPassword::new(None);
    let mut warned = HashSet::new();
    let keys: Vec<Key> = (0..=WARNED_MOST)
        .map(|n| {
            let port = u16::try_from(1 + n).unwrap();
            let route = through(ProxyKind::Socks5, &format!("127.0.0.1:{port}"), None);
            key(&route, &handle)
        })
        .collect();
    for key in &keys[..WARNED_MOST] {
        assert!(first_warning(&mut warned, key));
        assert!(!first_warning(&mut warned, key), "a second warning");
    }
    assert_eq!(warned.len(), WARNED_MOST);
    assert!(first_warning(&mut warned, &keys[WARNED_MOST]));
    assert_eq!(warned.len(), 1);
    assert!(
        first_warning(&mut warned, &keys[0]),
        "the emptied set kept a key"
    );
}
