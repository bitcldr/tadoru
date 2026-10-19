//! The rules that every stub read from any text holds, shared by the fuzz targets `zone_read` and
//! `stub_learn` and the replay of the regressions in `tests/regressions.rs`, so all three check the
//! same thing. Each includes this file by its path, and no crate exports it.

use std::collections::HashSet;
use std::time::Duration;

use dns_proto::Name;
use zone::{LearnedStub, StubServer, StubServers, StubState};

/// Hold the reader of a `stub.zone` to its rules on any text: a stub or a refusal, never a panic.
/// A stub holds the rules of its servers and timers within their bounds, its text reads back
/// equal, and its state follows its age.
pub fn learned_holds(apex: &Name<'_>, text: &str, named: &str) {
    let Ok(stub) = LearnedStub::read(apex, text) else {
        return;
    };
    // The body with its first line blank, as the reader gives it to the reader of a static stub.
    let body = format!("\n{}", text.split_once('\n').map_or("", |(_, body)| body));
    stub_holds(apex, &body, named);
    let servers = StubServers::read(apex, &body).expect("the body of a learned stub");
    assert_eq!(stub.servers(), &servers, "{named}: the servers of the body");
    // The bounds of the design, written here rather than taken from the constants, so a change
    // of a bound fails the check.
    let secs = Duration::from_secs;
    let timers = stub.timers();
    assert!(
        (secs(300)..=secs(86_400)).contains(&timers.refresh()),
        "{named}: {timers:?}"
    );
    assert!(
        (secs(60)..=secs(3_600)).contains(&timers.retry()) && timers.retry() <= timers.refresh(),
        "{named}: {timers:?}"
    );
    assert!(
        (timers.refresh()..=secs(2_419_200)).contains(&timers.expire()),
        "{named}: {timers:?}"
    );
    let again = LearnedStub::read(apex, &stub.to_text()).expect("the text of a learned stub");
    assert_eq!(again, stub, "{named}: the text does not read back");
    let refreshed = stub.refreshed();
    let at = |seconds: Duration| refreshed + seconds;
    assert_eq!(stub.state(at(Duration::ZERO)), StubState::Fresh, "{named}");
    if timers.refresh() < timers.expire() {
        assert_eq!(stub.state(at(timers.refresh())), StubState::Due, "{named}");
    }
    assert_eq!(
        stub.state(at(timers.expire())),
        StubState::Expired,
        "{named}"
    );
    if let Some(before) = refreshed.checked_sub(Duration::from_secs(1)) {
        assert_eq!(stub.state(before), StubState::Due, "{named}");
    }
}

/// Whether `name` is `localhost` or under it: its last label is `localhost` in any ASCII case.
/// Written here rather than taken from `zone`, so the checks share no code with what they check.
pub fn under_localhost(name: &Name<'_>) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

/// Whether the walk can send a query to `address`: not loopback, no address and the rest of
/// 0.0.0.0/8, not link-local, multicast or the IPv4 broadcast address, with an IPv4 address in its
/// IPv6 form read as the IPv4 address. Written here rather than taken from `tadoru_core`, so the
/// checks share no code with what they check.
pub fn sendable(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(four) => {
            let [first, second, ..] = four.octets();
            !(first == 0
                || first == 127
                || (first == 169 && second == 254)
                || (224..=239).contains(&first)
                || four == std::net::Ipv4Addr::BROADCAST)
        }
        std::net::IpAddr::V6(six) => {
            let first = six.segments()[0];
            !(six == std::net::Ipv6Addr::UNSPECIFIED
                || six == std::net::Ipv6Addr::LOCALHOST
                || first & 0xffc0 == 0xfe80
                || first & 0xff00 == 0xff00)
        }
    }
}

/// Hold the static stub reader to its rules on the text of `records.zone`, as `config` reads a
/// static stub: the servers or a refusal, never a panic. `named` says where the text came from.
pub fn stub_holds(apex: &Name<'_>, text: &str, named: &str) {
    let stub = match StubServers::read(apex, text) {
        Ok(stub) => stub,
        Err(error) => {
            assert!(
                error.line().is_none_or(|line| line > 0),
                "{named}: line 0: {error}"
            );
            assert!(!error.to_string().is_empty() && !error.without_line().is_empty());
            return;
        }
    };
    let servers = stub.servers();
    assert!(
        (1..=8).contains(&servers.len()),
        "{named}: {} servers",
        servers.len()
    );
    let mut names = HashSet::new();
    for server in servers {
        assert!(server.addresses().len() <= 8, "{named}");
        assert!(
            server.addresses().iter().all(|address| sendable(*address)),
            "{named}: an address that the walk never asks: {server:?}"
        );
        // A master file holds no name outside its zone, so an address is of a server inside it.
        assert!(
            server.addresses().is_empty() || server.name().is_subdomain_of(apex),
            "{named}: an address of a server outside the zone: {server:?}"
        );
        assert!(
            !under_localhost(server.name()),
            "{named}: a server under localhost: {server:?}"
        );
        assert!(
            names.insert(server.name().wire().to_ascii_lowercase()),
            "{named}: a server twice: {server:?}"
        );
    }
    let reachable = |server: &&StubServer| {
        !server.addresses().is_empty() || !server.name().is_subdomain_of(apex)
    };
    assert!(
        servers.iter().any(|server| reachable(&server)),
        "{named}: no server to ask"
    );
    assert_eq!(
        stub.warnings().len(),
        servers.iter().filter(|server| !reachable(server)).count(),
        "{named}"
    );
}
