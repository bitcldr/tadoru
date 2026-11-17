use std::net::SocketAddr;

use rustls::pki_types::ServerName;
use tadoru_core::{Proxy, ProxyKind, Secret};

use super::*;
use crate::connections::Key;
use crate::upstream::{Upstream, UpstreamProtocol};

const USER: &str = "marker-user-5f1c";
const PASSWORD: &str = "marker-password-9b2e";

fn password(text: &str) -> Option<Credential> {
    Some(Credential::Password(Secret::new(text)))
}

/// The one address of a DoT upstream at `192.0.2.1:853` on `route`.
fn address(route: &Route) -> UpstreamAddress {
    let socket: SocketAddr = "192.0.2.1:853".parse().unwrap();
    Upstream::tls(ServerName::try_from("dns.test").unwrap(), [socket])
        .routed_for_tests(route)
        .addresses()[0]
        .clone()
}

fn through(user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: Proxy::new(ProxyKind::Socks5, "127.0.0.1:9050".parse().unwrap()).unwrap(),
        user: user.map(str::to_owned),
    }
}

fn key(route: &Route, handle: &ProxyPassword) -> Key {
    let address = address(route);
    Key::of(UpstreamProtocol::Tls, &address, &Way::of(&address, handle))
}

/// With a user, a set of the password moves the key, and a key read twice with no set is the same.
/// With no user, and direct, the password is never read: a set moves no key. Break: read the stamp
/// for every route through a proxy (the key with no user moves).
#[test]
fn a_set_moves_the_key_of_a_route_with_a_user_alone() {
    let handle = ProxyPassword::new(password("one"));
    for (route, moves) in [
        (through(Some(USER)), true),
        (through(None), false),
        (Route::Direct, false),
    ] {
        let before = key(&route, &handle);
        assert_eq!(before, key(&route, &handle), "{route:?}");
        handle.set(password("two"));
        assert_eq!(before != key(&route, &handle), moves, "{route:?}");
    }
}

/// Two handles made apart, each at the count 0 with a password of its own, make two keys on one
/// route, and two clones of one handle make one key (review PR-P-001). A set through a clone
/// reaches the other clone. Break: leave the handle out of the stamp (the first two keys match).
#[test]
fn each_handle_is_a_namespace_of_its_own() {
    let route = through(Some(USER));
    let one = ProxyPassword::new(password("one"));
    let two = ProxyPassword::new(password("two"));
    assert_ne!(key(&route, &one), key(&route, &two));
    let clone = one.clone();
    assert_eq!(key(&route, &one), key(&route, &clone));
    clone.set(password("three"));
    assert_eq!(key(&route, &one), key(&route, &clone));
    let (_, held) = one.now();
    assert!(
        matches!(&held.credential, Some(Credential::Password(secret)) if secret.expose() == "three"),
        "the set through a clone did not reach the handle"
    );
}

/// The count and the credential of one set are read together, never the credential of one set
/// with the count of another. Each of many sets is read back with its own count.
#[test]
fn a_set_is_read_with_its_own_count() {
    let handle = ProxyPassword::new(None);
    let (first, held) = handle.now();
    assert!(held.credential.is_none());
    for n in 1..=50_u64 {
        handle.set(password(&format!("p{n}")));
        let (stamp, held) = handle.now();
        assert_eq!(stamp.sets, first.sets + n);
        assert!(
            matches!(&held.credential, Some(Credential::Password(secret)) if secret.expose() == format!("p{n}")),
            "set {n}"
        );
    }
}

/// No `Debug` holds the user or the password: the handle in each of its three states, the way, the
/// key and the address. Each output names what it is first, so an empty output cannot pass.
#[test]
fn no_debug_holds_the_credential() {
    let route = through(Some(USER));
    let address = address(&route);
    for (credential, state) in [
        (password(PASSWORD), "set"),
        (Some(Credential::Unreadable), "unreadable"),
        (None, "none"),
    ] {
        let handle = ProxyPassword::new(credential);
        let way = Way::of(&address, &handle);
        let outputs = [
            format!("{handle:?}"),
            format!("{way:?}"),
            format!("{:?}", Key::of(UpstreamProtocol::Tls, &address, &way)),
            format!("{address:?}"),
        ];
        assert!(outputs[0].contains(state), "{}", outputs[0]);
        assert!(outputs[1].starts_with("Way"), "{}", outputs[1]);
        for output in &outputs[1..] {
            assert!(output.contains("127.0.0.1:9050"), "{output}");
        }
        for output in outputs {
            assert!(!output.contains(USER), "the user is in a Debug");
            assert!(!output.contains(PASSWORD), "the password is in a Debug");
        }
    }
}
