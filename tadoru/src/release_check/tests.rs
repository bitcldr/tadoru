//! The tests of the check against a fake feed, through fake proxies and a lookup fixture. No test
//! reaches the network: every name is under `.invalid`, and every lookup goes to the fixture.

pub(crate) mod fakes;
mod network;
mod task;
mod timing;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use outbound::Credential;
use tadoru_core::{Proxy as ProxyAddress, ProxyKind, Release, RequestKind, Routes, Secret};

use self::fakes::{Asked, Authority, FakeFeed, Lookups, Reply};
use crate::release_check::{Failure, Feed, Gate, Way};

/// The name of the fake feed, which the fake proxies map and the fixture can map.
const NAME: &str = "feed.invalid";
/// The path of the list of releases of the fake feed.
const PATH: &str = "/repos/owner/name/releases";
/// The version of the build that the feed of a test names in its user agent.
const VERSION: &str = "1.2.3";
/// The wall clock of every test: 2023-11-14 22:13:20 UTC.
const WALL: u64 = 1_700_000_000;

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL)
}

fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// The routes with the proxy of `kind` at `address` for `updates`, with `user`.
fn through(kind: ProxyKind, address: SocketAddr, user: Option<&str>) -> Routes {
    Routes::new(
        ProxyAddress::new(kind, address),
        vec![RequestKind::Updates],
        Vec::new(),
        user.map(String::from),
    )
    .unwrap()
}

fn password(text: &str) -> Option<Credential> {
    Some(Credential::Password(Secret::new(text)))
}

/// A feed of the test, named [`NAME`], at the port of `fake`, with the fixture `lookups`.
fn feed_of(authority: &Authority, fake: &FakeFeed, lookups: &Arc<Lookups>) -> Feed {
    Feed::test(
        NAME,
        fake.port(),
        PATH,
        authority.roots(),
        lookups.net(),
        VERSION,
    )
}

/// The versions of `releases`, as text.
fn versions(releases: &[Release]) -> Vec<String> {
    releases
        .iter()
        .map(|release| release.version().to_string())
        .collect()
}

/// One check of a feed that answers `reply` to page 1, direct through the fixture.
async fn direct_check(
    reply: impl Fn(&Asked) -> Reply + Send + Sync + 'static,
) -> Result<Vec<Release>, Failure> {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, reply).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let feed = feed_of(&authority, &fake, &lookups);
    feed.check(&Way::new(Routes::direct(), None), wall, Gate::Open)
        .await
}
