//! The update check through the commit of a revision and the start: the settings turn it on and
//! off, the routes of the revision reach each page, and the order of the routes and the check in a
//! commit.
//!
//! The runtime runs on one thread, and the commits run outside it, as the commit of the start runs
//! outside `runtime.enter()`. The clock stands still only while the task waits for its next check,
//! and runs again before each check, so no deadline of a page passes early. Every wait for the
//! network is bounded on the real clock. No test reaches the network: the feed is under `.invalid`,
//! and every lookup goes to the fixture.
//!
//! The tests that set a hook of the update check run in a build with debug assertions alone,
//! because the hooks of `front` are not in a build without them.

use std::cell::RefCell;
#[cfg(debug_assertions)]
use std::rc::Rc;
#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(debug_assertions)]
use serde_json::{Value, json};
#[cfg(debug_assertions)]
use tadoru_core::Routes;
use tadoru_core::{ProxyKind, Version};
#[cfg(debug_assertions)]
use tokio::time::Instant;

use super::*;
use crate::release_check::Feed;
#[cfg(debug_assertions)]
use crate::release_check::ReleaseCheck;
#[cfg(debug_assertions)]
use crate::release_check::hooks::{Lookups, Probe};
#[cfg(debug_assertions)]
use crate::release_check::testing::{
    Act, Asked, BOUND, FakeFeed, Proxy, Reply, json as body, releases,
};
#[cfg(debug_assertions)]
use crate::release_check::testing::{Authority, full_page};
#[cfg(debug_assertions)]
use crate::release_check::{Draws, Parts, Source, Wall};

/// What a test runs in [`Reload::commit`] just before the routes of the revision are set
/// (`false`) and just after (`true`).
type Hook = Box<dyn FnMut(&Reload, bool)>;

thread_local! {
    /// The hook of this thread, where a test set one.
    static AROUND_ROUTES: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// The hook of `Reload::commit`, on each side of the write of the routes.
pub(crate) fn around_routes(reload: &Reload, set: bool) {
    let hook = AROUND_ROUTES.take();
    if let Some(mut hook) = hook {
        hook(reload, set);
        AROUND_ROUTES.set(Some(hook));
    }
}

/// The name of the fake feed, which the fake proxies and the fixture map.
#[cfg(debug_assertions)]
const NAME: &str = "feed.invalid";
/// The path of the list of releases of the fake feed.
#[cfg(debug_assertions)]
const PATH: &str = "/repos/owner/name/releases";
#[cfg(debug_assertions)]
const MINUTE: Duration = Duration::from_secs(60);
#[cfg(debug_assertions)]
const HOUR: Duration = Duration::from_secs(3600);

/// A server of the tests with a check of a fake feed, and what the test reads of it.
#[cfg(debug_assertions)]
struct Rig {
    /// The commit of a revision, under the publishing lock of `live`, as the write path runs it.
    reload: Reload,
    live: settings::Live,
    probe: Arc<Probe>,
    /// The revision of the next commit.
    next: AtomicU64,
    _dir: tempfile::TempDir,
}

#[cfg(debug_assertions)]
impl Rig {
    /// A server whose check asks `feed`, for a binary of the version `running`, on the way of the
    /// handles of the run, with a draw of 0 so the first check comes at 1 minute.
    fn new(runtime: &tokio::runtime::Runtime, feed: Feed, running: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = test_reload(runtime, dir.path());
        let probe = Arc::new(Probe::default());
        let parts = Parts {
            source: Arc::new(Source::Feed(feed)),
            way: base.ways.updates().clone(),
            wall: Wall::System,
            draws: Draws::Fixed(0),
            probe: Some(Arc::clone(&probe)),
            pause: None,
        };
        let check = ReleaseCheck::with(runtime.handle().clone(), parts, running);
        Self::around(
            Reload {
                release_check: Some(check),
                ..base
            },
            probe,
            dir,
        )
    }

    fn around(reload: Reload, probe: Arc<Probe>, dir: tempfile::TempDir) -> Self {
        Self {
            reload,
            live: settings::Live::new(revision(0, "")),
            probe,
            next: AtomicU64::new(1),
            _dir: dir,
        }
    }

    /// Commit and publish the next revision, whose `node.toml` is `node`.
    fn commit(&self, node: &str) {
        let snapshot = revision(self.next.fetch_add(1, Ordering::SeqCst), node);
        self.live
            .publish_after(snapshot, |snapshot| self.reload.commit(snapshot));
    }

    fn check(&self) -> &ReleaseCheck {
        self.reload.release_check.as_ref().unwrap()
    }

    /// The field `update` of `GET /api/info`, as a reader of the running snapshot gets it.
    fn field(&self) -> Value {
        let process = process(api::info::Started::now(), Some(self.check().slot()));
        let info = process.info(
            Instant::now().into_std(),
            &self.live.snapshot().node,
            Vec::new(),
        );
        serde_json::to_value(info).unwrap()["update"].clone()
    }
}

/// Revision `revision`, whose `node.toml` is `node` with the loopback allowed to ask, and whose
/// other files are empty.
#[cfg(debug_assertions)]
fn revision(revision: u64, node: &str) -> settings::Snapshot {
    let server: settings::raw::Server = toml::from_str("").unwrap();
    let server = settings::Server::validate(server, std::path::Path::new("server.toml")).unwrap();
    let blocking =
        settings::Blocking::from_text("", std::path::Path::new("blocking.toml")).unwrap();
    let text = format!("allow_recursion = [\"127.0.0.0/8\"]\n{node}");
    let node: settings::raw::Node = toml::from_str(&text).unwrap();
    let node = settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        node,
        server,
        blocking,
        Default::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// One thread, so the clock of tokio can stand still.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Yield a while, so each task that is ready runs.
#[cfg(debug_assertions)]
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// Wait on the real clock, within [`BOUND`], until `done`.
#[cfg(debug_assertions)]
async fn within(done: impl Fn() -> bool, what: &str) {
    let waited = tokio::time::timeout(BOUND, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "{what} did not happen");
}

/// Run the still clock past the deadline `at` of the probe, the wait before a check, and let the
/// clock run again for the check.
#[cfg(debug_assertions)]
async fn to_check(probe: &Probe, at: usize) {
    probe.wait(at + 1).await;
    let deadline = probe.deadlines()[at];
    tokio::time::pause();
    tokio::time::advance(
        deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(1),
    )
    .await;
    tokio::time::resume();
}

/// The fake feed and the parts of a feed of the test on it, with the fixture `lookups`.
#[cfg(debug_assertions)]
async fn fake_feed(
    reply: impl Fn(&Asked) -> Reply + Send + Sync + 'static,
    lookups: &Arc<Lookups>,
) -> (Authority, FakeFeed, Feed) {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, reply).await;
    let feed = Feed::test(NAME, fake.port(), PATH, authority.roots(), lookups.net());
    (authority, fake, feed)
}

/// A feed that answers one release, `v9.9.9`, to every page.
#[cfg(debug_assertions)]
fn one_release(_: &Asked) -> Reply {
    Reply::Bytes(body(&releases(&["v9.9.9"])))
}

/// The routes through a proxy of `kind` at `proxy`, as `node.toml` writes them.
#[cfg(debug_assertions)]
fn through(kind: ProxyKind, proxy: std::net::SocketAddr) -> String {
    let scheme = match kind {
        ProxyKind::Socks5 => "socks5",
        ProxyKind::Http => "http",
    };
    format!("outbound_proxy = \"{scheme}://{proxy}\"\n")
}

#[cfg(debug_assertions)]
async fn proxy_of(kind: ProxyKind, fake: &FakeFeed) -> Proxy {
    let map = [(NAME, fake.address())];
    match kind {
        ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel).await,
        ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
    }
}

/// The version that the field names as `latest`, once it reads `ok`.
#[cfg(debug_assertions)]
async fn checked(rig: &Rig) -> Value {
    within(|| rig.field()["state"] == "ok", "a good check").await;
    rig.field()["latest"].clone()
}

/// With the check off, past the first wait and past a day, the feed counts no request and nothing
/// waits for a check. The control, on the same server and clock, turns it on and the feed counts
/// one. Break: give `update_choice` a choice while `update_check` is off, and a deadline is armed
/// and a request comes.
#[cfg(debug_assertions)]
#[test]
fn an_off_check_asks_nothing() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let rig = Rig::new(&runtime, feed, "0.1.0");
    rig.commit("");
    runtime.block_on(async {
        settle().await;
        tokio::time::pause();
        tokio::time::advance(10 * MINUTE + Duration::from_secs(1)).await;
        settle().await;
        tokio::time::advance(25 * HOUR).await;
        settle().await;
        tokio::time::resume();
    });
    assert!(rig.probe.deadlines().is_empty());
    assert_eq!(fake.accepted(), 0);
    assert!(lookups.asked().is_empty(), "{:?}", lookups.asked());
    assert_eq!(rig.field(), Value::Null);

    rig.commit("update_check = true\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        assert_eq!(checked(&rig).await, "9.9.9");
    });
    assert_eq!(fake.accepted(), 1);
}

/// A good check, then a revision that turns the check off: the field goes at once, a reader that
/// loaded the snapshot of before the commit reads `waiting`, and past a day the
/// feed counts no other request. Break: take the call of the check out of `Reload::commit`, and
/// the field stays and the next check comes.
#[cfg(debug_assertions)]
#[test]
fn a_revision_that_turns_the_check_off_stops_it() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let rig = Rig::new(&runtime, feed, "0.1.0");
    rig.commit("update_check = true\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        checked(&rig).await;
        rig.probe.wait(2).await;
    });

    let seen = RefCell::new(Value::Null);
    let snapshot = revision(rig.next.fetch_add(1, Ordering::SeqCst), "");
    rig.live.publish_after(snapshot, |snapshot| {
        rig.reload.commit(snapshot);
        // The pointer has not moved yet: a reader of now loads the snapshot with the check on.
        *seen.borrow_mut() = rig.field();
    });
    assert_eq!(*seen.borrow(), json!({"state": "waiting"}));
    assert_eq!(rig.field(), Value::Null);
    assert!(!rig.check().on());

    runtime.block_on(async {
        tokio::time::pause();
        tokio::time::advance(25 * HOUR).await;
        settle().await;
        tokio::time::resume();
        settle().await;
    });
    assert_eq!(fake.accepted(), 1);
    assert_eq!(rig.probe.deadlines().len(), 2);
}

/// Through the real settings: a proxy of each kind with the default `outbound_proxy_for`, which
/// holds `updates`. The check reads the feed through the proxy: the fixture looks up no name, and
/// its one socket goes to the proxy, none to the feed. Break: leave `set_routes` out of the commit,
/// and the check goes direct, through a fixture that knows no name, and fails.
#[cfg(debug_assertions)]
#[test]
fn the_check_takes_the_proxy_of_the_settings() {
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let runtime = runtime();
        let lookups = Lookups::new(&[]);
        let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
        let proxy = runtime.block_on(proxy_of(kind, &fake));
        let rig = Rig::new(&runtime, feed, "0.1.0");
        rig.commit(&format!(
            "update_check = true\n{}",
            through(kind, proxy.address())
        ));
        runtime.block_on(async {
            to_check(&rig.probe, 0).await;
            assert_eq!(checked(&rig).await, "9.9.9", "{kind:?}");
        });
        let sent = proxy.sent();
        assert_eq!(sent.accepted, 1, "{kind:?} {sent:?}");
        assert!(
            !sent.connects.is_empty() && sent.connects.iter().all(|to| to.starts_with(NAME)),
            "{kind:?} {sent:?}"
        );
        assert!(lookups.asked().is_empty(), "{kind:?}");
        // The one socket of the check goes to the proxy, and none to the feed direct.
        assert_eq!(lookups.opened(), [proxy.address()], "{kind:?}");
        assert_eq!(fake.accepted(), 1, "{kind:?}");
    }
}

/// `updates` taken out of `outbound_proxy_for`: the check goes direct, through the fixture, and
/// the proxy gets nothing. The control of the counters of the test above.
#[cfg(debug_assertions)]
#[test]
fn a_check_that_the_proxy_does_not_cover_goes_direct() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let proxy = runtime.block_on(proxy_of(ProxyKind::Socks5, &fake));
    let rig = Rig::new(&runtime, feed, "0.1.0");
    rig.commit(&format!(
        "update_check = true\n{}outbound_proxy_for = [\"blocklists\", \"acme\"]\n",
        through(ProxyKind::Socks5, proxy.address())
    ));
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        checked(&rig).await;
    });
    assert_eq!(lookups.asked(), [NAME]);
    assert_eq!(proxy.sent().accepted, 0);
    assert_eq!(fake.accepted(), 1);
}

/// The rule of the outbound proxy, for the update check: where the proxy cannot
/// carry the request (it maps no name), the check fails and no direct socket opens. The fixture
/// knows the feed and the feed listens, so a direct attempt would succeed. Break: fall back to a
/// direct hop after a failure of the proxy.
#[cfg(debug_assertions)]
#[test]
fn a_proxy_that_cannot_carry_the_request_leaves_no_direct_socket() {
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let runtime = runtime();
        let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
        let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
        let proxy = runtime.block_on(async {
            match kind {
                ProxyKind::Socks5 => Proxy::socks5(&[], Act::Tunnel).await,
                ProxyKind::Http => Proxy::http(&[], Act::Tunnel).await,
            }
        });
        let rig = Rig::new(&runtime, feed, "0.1.0");
        rig.commit(&format!(
            "update_check = true\n{}",
            through(kind, proxy.address())
        ));
        runtime.block_on(async {
            to_check(&rig.probe, 0).await;
            within(|| rig.field()["state"] == "failed", "a failed check").await;
        });
        assert!(!proxy.sent().connects.is_empty(), "{kind:?}: not asked");
        assert!(lookups.asked().is_empty(), "{kind:?}: a lookup");
        assert_eq!(lookups.opened(), [proxy.address()], "{kind:?}");
        assert_eq!(fake.accepted(), 0, "{kind:?}: the feed was reached");
    }
}

/// A revision that adds the proxy: the next check takes it. Break: read the routes once, when the
/// check starts, and the second check goes direct again.
#[cfg(debug_assertions)]
#[test]
fn a_revision_that_adds_the_proxy_reaches_the_next_check() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let proxy = runtime.block_on(proxy_of(ProxyKind::Http, &fake));
    let rig = Rig::new(&runtime, feed, "0.1.0");
    rig.commit("update_check = true\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        checked(&rig).await;
    });
    assert_eq!(lookups.asked().len(), 1);
    assert_eq!(proxy.sent().accepted, 0);

    rig.commit(&format!(
        "update_check = true\n{}",
        through(ProxyKind::Http, proxy.address())
    ));
    runtime.block_on(async {
        to_check(&rig.probe, 1).await;
        within(|| fake.accepted() == 2, "the second check").await;
    });
    assert_eq!(proxy.sent().accepted, 1);
    assert_eq!(lookups.asked().len(), 1);
}

/// A revision that adds the proxy while page 1 is held: page 1 went direct, and page 2 goes
/// through the proxy. Break: select the route once for the whole check.
#[cfg(debug_assertions)]
#[test]
fn a_proxy_added_between_two_pages_carries_the_second() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let pages = |asked: &Asked| match asked.page {
        1 => Reply::Held(body(&full_page())),
        _ => Reply::Bytes(body(&releases(&["v9.9.9"]))),
    };
    let (_authority, fake, feed) = runtime.block_on(fake_feed(pages, &lookups));
    let proxy = runtime.block_on(proxy_of(ProxyKind::Socks5, &fake));
    let rig = Rig::new(&runtime, feed, "0.1.0");
    rig.commit("update_check = true\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        fake.arrived().await;
    });
    rig.commit(&format!(
        "update_check = true\n{}",
        through(ProxyKind::Socks5, proxy.address())
    ));
    runtime.block_on(async {
        fake.release();
        assert_eq!(checked(&rig).await, "9.9.9");
    });
    assert_eq!(fake.pages(), [1, 2]);
    assert_eq!(lookups.asked(), [NAME]);
    assert_eq!(proxy.sent().accepted, 1);
}

/// A commit changes `update_prereleases`, and the field picks again from the last good check, with
/// no request. Break: `update_choice` always skips pre-releases, or always counts them.
#[cfg(debug_assertions)]
#[test]
fn a_change_of_the_choice_of_prereleases_picks_again() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let both = |_: &Asked| Reply::Bytes(body(&releases(&["v1.3.0-rc.1", "v1.2.0"])));
    let (_authority, fake, feed) = runtime.block_on(fake_feed(both, &lookups));
    let rig = Rig::new(&runtime, feed, "1.1.0");
    rig.commit("update_check = true\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        assert_eq!(checked(&rig).await, "1.2.0");
        rig.probe.wait(2).await;
    });
    rig.commit("update_check = true\nupdate_prereleases = true\n");
    assert_eq!(rig.field()["latest"], "1.3.0-rc.1");
    rig.commit("update_check = true\nupdate_prereleases = false\n");
    assert_eq!(rig.field()["latest"], "1.2.0");
    runtime.block_on(settle());
    assert_eq!(fake.accepted(), 1);
    assert_eq!(rig.probe.deadlines().len(), 2);
}

/// A server that runs a pre-release counts pre-releases with `update_prereleases` off.
#[cfg(debug_assertions)]
#[test]
fn a_running_prerelease_counts_prereleases() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let both = |_: &Asked| Reply::Bytes(body(&releases(&["v1.3.0-rc.1", "v1.2.0"])));
    let (_authority, _fake, feed) = runtime.block_on(fake_feed(both, &lookups));
    let rig = Rig::new(&runtime, feed, "1.1.0-rc.1");
    rig.commit("update_check = true\nupdate_prereleases = false\n");
    runtime.block_on(async {
        to_check(&rig.probe, 0).await;
        assert_eq!(checked(&rig).await, "1.3.0-rc.1");
    });
}

/// The order of a commit, seen just before and just after its routes are set. A
/// revision that turns the check off and drops the proxy has stopped the check before the routes
/// change. A revision that turns it on with a proxy starts it only after the routes are its own.
/// Break: stop the check after `set_routes`, or start it before.
#[cfg(debug_assertions)]
#[test]
fn a_commit_stops_the_check_before_the_routes_and_starts_it_after() {
    let runtime = runtime();
    let lookups = Lookups::new(&[]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let proxy = format!(
        "update_check = true\n{}",
        through(ProxyKind::Socks5, fake.address())
    );
    let rig = Rig::new(&runtime, feed, "0.1.0");
    let seen: Rc<RefCell<Vec<(bool, bool, Routes)>>> = Rc::default();
    {
        let seen = Rc::clone(&seen);
        AROUND_ROUTES.set(Some(Box::new(move |reload: &Reload, set: bool| {
            let check = reload.release_check.as_ref().unwrap();
            seen.borrow_mut()
                .push((set, check.on(), (*check.routes()).clone()));
        })));
    }
    rig.commit(&proxy);
    assert!(rig.check().on());
    rig.commit("");
    assert!(!rig.check().on());
    AROUND_ROUTES.set(None);
    let routes_of = |text: &str| revision(0, text).node.routes().clone();
    let (direct, through) = (routes_of(""), routes_of(&proxy));
    // The handles of the run start with no proxy, before the first commit writes the routes.
    assert_eq!(
        *seen.borrow(),
        [
            (false, false, Routes::direct()),
            (true, false, through.clone()),
            (false, false, through),
            (true, false, direct),
        ]
    );
}

/// The check that the start builds takes the way that each commit writes, and the version that
/// this build names, which the user agent of its feed names too. Break: a way of its own with no
/// proxy, another version than the one this build names, or a feed that `ReleaseCheck::new` does not give the version.
#[test]
fn the_check_of_the_start_takes_the_ways_of_the_run() {
    let runtime = runtime();
    let ways = outbound_ways::Ways::new(&secrets::Held::Unset);
    let check = release_check(
        runtime.handle().clone(),
        Feed::github(rustls::RootCertStore::empty()),
        &ways,
    );
    let routes = outbound_ways::testing::proxy_routes(ProxyKind::Socks5, true);
    ways.set_routes(&routes);
    assert_eq!(*check.routes(), routes);
    assert_eq!(
        check.running(),
        Version::parse(RELEASE_VERSION).ok().as_ref()
    );
    let request = check.feed().unwrap().request(1).unwrap();
    assert_eq!(
        request.headers()["user-agent"],
        format!("tadoru/{RELEASE_VERSION}").as_str()
    );
}

/// The start of a server with `update_check` on in its first revision, through the function that
/// the start calls, to a finished check: the commit runs outside any runtime, as at the start, and
/// the task starts through the handle. Break: spawn the task with `tokio::spawn`, which panics
/// outside a runtime, or leave the call of the check out of the commit, and no check ends.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_the_check_on_runs_a_check() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let dir = tempfile::tempdir().unwrap();
    let base = test_reload(&runtime, dir.path());
    let check = release_check(runtime.handle().clone(), feed, &base.ways);
    let rig = Rig::around(
        Reload {
            release_check: Some(check),
            ..base
        },
        Arc::default(),
        dir,
    );
    rig.commit("update_check = true\n");
    runtime.block_on(async {
        // The task arms its first wait, of 1 to 10 minutes by a random draw, and the still clock
        // runs past the longest.
        settle().await;
        tokio::time::pause();
        tokio::time::advance(10 * MINUTE + Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_eq!(checked(&rig).await, "9.9.9");
    });
    assert_eq!(fake.accepted(), 1);
}

/// The stop of a run closes the check before its waits. A writer
/// that the stop waits for commits a revision with the check on during those waits: the check
/// stays closed, and past a day it asks nothing. Break: take the close out of `wind_down`, or move
/// it after the waits, and the revision of the writer finds the check on, and its check asks the
/// fixture. A commit that never returns fails the wait for the writer within its bound.
#[cfg(debug_assertions)]
#[test]
fn a_writer_that_commits_during_the_stop_starts_no_check() {
    let runtime = runtime();
    let lookups = Lookups::new(&[(NAME, std::net::IpAddr::from([127, 0, 0, 1]))]);
    let (_authority, fake, feed) = runtime.block_on(fake_feed(one_release, &lookups));
    let rig = Arc::new(Rig::new(&runtime, feed, "0.1.0"));
    rig.commit("update_check = true\n");
    runtime.block_on(rig.probe.wait(1));
    let committed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (go, held) = std::sync::mpsc::channel::<()>();
    // The writer, held until the stop has begun, as a change that the stop waits for. A thread
    // that nothing joins, so a commit that never returns fails the wait below within its bound, and
    // the test ends with that failure rather than hanging on the thread.
    {
        let (rig, committed) = (Arc::clone(&rig), Arc::clone(&committed));
        std::thread::spawn(move || {
            if held.recv().is_ok() {
                rig.commit("update_check = true\nupdate_prereleases = true\n");
                committed.store(true, Ordering::SeqCst);
            }
        });
    }
    runtime.block_on(wind_down(Some(rig.check()), async {
        go.send(()).unwrap();
        within(
            || committed.load(Ordering::SeqCst),
            "the commit of the writer",
        )
        .await;
        settle().await;
        tokio::time::pause();
        tokio::time::advance(25 * HOUR).await;
        settle().await;
        tokio::time::resume();
        settle().await;
    }));
    assert!(!rig.check().on());
    assert!(lookups.asked().is_empty(), "{:?}", lookups.asked());
    assert_eq!(fake.accepted(), 0);
    assert_eq!(rig.probe.deadlines().len(), 1);
}

/// The version that this build names reads, so the start, which passes it, never meets the report
/// of `version`.
#[test]
fn the_version_of_this_build_reads() {
    assert!(Version::parse(RELEASE_VERSION).is_ok());
}
