#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use tadoru_core::{Addresses, Bypass, Proxy, ProxyKind, RequestKind, Routes};

use super::*;
use crate::cross_file::Judged;

const FILE: &str = "server.toml";

fn unrouted(text: &str) -> Unrouted {
    let raw: crate::raw::Server = toml::from_str(text).unwrap();
    Server::validate_unrouted(raw, Path::new(FILE)).unwrap()
}

/// Routes through a proxy of `kind` for `kinds`, with `bypass`.
fn through(kind: ProxyKind, kinds: &[RequestKind], bypass: &[&str]) -> Routes {
    let proxy = Proxy::new(kind, "127.0.0.1:9050".parse().unwrap());
    let bypass = bypass
        .iter()
        .map(|text| Bypass::parse(text).unwrap())
        .collect();
    Routes::new(proxy, kinds.to_vec(), bypass, None).unwrap()
}

/// SOCKS5 for the forwarders, as for DNS over Tor.
fn socks() -> Routes {
    through(ProxyKind::Socks5, &[RequestKind::Forwarders], &[])
}

/// The server of `text` on `routes`.
fn read(text: &str, routes: &Routes) -> Result<Server, ConfigError> {
    routed(unrouted(text), routes, Judged::New)
}

/// The setting and the words of the refusal of `text` on `routes`, which names `server.toml`.
fn refused(text: &str, routes: &Routes) -> (String, String) {
    let error = read(text, routes).expect_err(text);
    assert_eq!(error.file, Path::new(FILE), "{error}");
    (error.setting.clone().unwrap_or_default(), error.to_string())
}

fn forwarders(entries: &[&str]) -> String {
    let entries: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    format!("forwarders = [{}]\n", entries.join(", "))
}

fn forward(entries: &[&str]) -> String {
    let entries: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    format!(
        "resolution = \"recurse\"\n[[forward]]\nsuffix = \"lab.example\"\nto = [{}]\n",
        entries.join(", ")
    )
}

/// The words of today for an encrypted entry with no list.
const NO_LIST: &str = "names no addresses. The server never looks a forwarder up";

/// An encrypted entry with no list becomes the named form on a SOCKS5 route for the forwarders,
/// in `forwarders` and in a `to`, and counts as one upstream. Break: make the named form on any
/// route, or skip the `to`.
#[test]
fn an_entry_with_no_list_is_named_on_a_socks5_route() {
    for text in ["tls://dns.example", "https://dns.example/dns-query"] {
        let server = read(&forwarders(&[text]), &socks()).unwrap();
        let [Forwarder::Encrypted(entry)] = server.forwarders() else {
            panic!("{text}: {:?}", server.forwarders());
        };
        assert_eq!(entry.addresses(), &Addresses::ByProxy, "{text}");
        let server = read(&forward(&[text]), &socks()).unwrap();
        let forward = server.forwards().iter().next().unwrap();
        let Forwarder::Encrypted(entry) = forward.first() else {
            panic!("{text}: a plain destination");
        };
        assert_eq!(entry.addresses(), &Addresses::ByProxy, "{text}");
    }
    // A name under onion, the hidden resolver.
    let onion = "https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query";
    assert!(read(&forwarders(&[onion]), &socks()).is_ok());
}

/// Every other route of an entry with no list keeps the refusal of today, with its setting and
/// its file: no proxy, an HTTP proxy, a SOCKS5 proxy without the forwarders, and a SOCKS5 proxy
/// whose bypass list holds the name. So a revision that takes away the SOCKS5 route of a named
/// entry is refused. Break: make the named form where the proxy is HTTP, or ignore the kinds or
/// the bypass list.
#[test]
fn an_entry_with_no_list_keeps_its_refusal_on_every_other_route() {
    let routes = [
        Routes::direct(),
        through(ProxyKind::Http, &[RequestKind::Forwarders], &[]),
        through(
            ProxyKind::Socks5,
            &[RequestKind::Blocklists, RequestKind::Acme],
            &[],
        ),
        through(ProxyKind::Socks5, &[RequestKind::Forwarders], &["example"]),
    ];
    for routes in &routes {
        let (setting, words) = refused(&forwarders(&["9.9.9.9", "tls://dns.example"]), routes);
        // The entry is refused before the list is held to one kind.
        assert_eq!(setting, "forwarders[1]", "{routes:?}");
        assert!(
            words.contains(&format!("tls://dns.example {NO_LIST}")),
            "{words}"
        );
        let (setting, words) = refused(&forward(&["tls://dns.example"]), routes);
        assert_eq!(setting, "forward[0].to[0]", "{routes:?}");
        assert!(words.contains(NO_LIST), "{words}");
    }
    // An address with no list keeps it on a SOCKS5 route too.
    let (setting, words) = refused(&forwarders(&["tls://192.0.2.1"]), &socks());
    assert_eq!(setting, "forwarders[0]");
    assert!(words.contains(NO_LIST), "{words}");
}

/// An entry with no list that is wrong in another way: on a SOCKS5 route the words of that
/// fault, and on any other route the refusal of today, so a file of today reads the same. Break:
/// read the named form before the route is known.
#[test]
fn a_named_entry_that_is_wrong_in_another_way_says_so_on_a_socks5_route_alone() {
    let text = forwarders(&["tls://dns.example:53"]);
    let (_, words) = refused(&text, &Routes::direct());
    assert!(words.contains(NO_LIST), "{words}");
    let (setting, words) = refused(&text, &socks());
    assert_eq!(setting, "forwarders[0]");
    assert!(words.contains("names port 53"), "{words}");
}

/// The limit of 8 counts an entry of the named form after it is made: one entry of eight
/// addresses and one named entry are nine upstreams, and seven and one are eight. Two encrypted
/// entries, so the count of entries cannot refuse it first. Break: count an
/// entry of `Addresses::ByProxy` as none, or count before the named form is made.
#[test]
fn the_limit_of_eight_counts_the_named_form() {
    let listed = |count: usize| {
        let addresses: Vec<String> = (1..=count).map(|at| format!("192.0.2.{at}")).collect();
        format!("tls://dns.example ({})", addresses.join(", "))
    };
    let nine = [listed(8), String::from("tls://named.example")];
    let eight = [listed(7), String::from("tls://named.example")];
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    let eight: Vec<&str> = eight.iter().map(String::as_str).collect();
    let (setting, words) = refused(&forwarders(&nine), &socks());
    assert_eq!(setting, "forwarders");
    assert!(words.contains("holds 9 addresses in all"), "{words}");
    assert_eq!(
        Forwarder::addresses_in(read(&forwarders(&eight), &socks()).unwrap().forwarders()),
        8
    );
    let (setting, words) = refused(&forward(&nine), &socks());
    assert_eq!(setting, "forward[0].to");
    assert!(words.contains("holds 9 addresses in all"), "{words}");
    assert!(read(&forward(&eight), &socks()).is_ok());
}

/// An entry of QUIC or HTTP/3 whose route is a proxy is refused, in `forwarders` and in a `to`,
/// listed or named. Direct, by the bypass list or with no proxy, it passes. Break: skip the `to`,
/// or test QUIC alone.
#[test]
fn a_forwarder_of_quic_through_a_proxy_is_refused() {
    let http = through(ProxyKind::Http, &[RequestKind::Forwarders], &[]);
    for text in [
        "quic://dns.example (192.0.2.1)",
        "h3://dns.example/dns-query (192.0.2.1)",
    ] {
        for routes in [&socks(), &http] {
            let (setting, words) = refused(&forwarders(&[text]), routes);
            assert_eq!(setting, "forwarders[0]", "{text}");
            assert!(words.contains("a proxy carries TCP alone"), "{words}");
            let (setting, _) = refused(&forward(&[text]), routes);
            assert_eq!(setting, "forward[0].to[0]", "{text}");
        }
        assert!(
            read(&forwarders(&[text]), &Routes::direct()).is_ok(),
            "{text}"
        );
        let bypassed = through(ProxyKind::Socks5, &[RequestKind::Forwarders], &["example"]);
        assert!(read(&forwarders(&[text]), &bypassed).is_ok(), "{text}");
    }
    let (setting, words) = refused(&forwarders(&["quic://dns.example"]), &socks());
    assert_eq!(setting, "forwarders[0]");
    assert!(words.contains("a proxy carries TCP alone"), "{words}");
    // TLS and a plain entry over TCP pass through it.
    assert!(read(&forwarders(&["tls://dns.example (192.0.2.1)"]), &socks()).is_ok());
    assert!(read(&forwarders(&["192.0.2.1"]), &socks()).is_ok());
}

/// An entry whose addresses split between the bypass list and the proxy is refused, with the
/// way out of its cause. Break: select on each address alone.
#[test]
fn an_entry_whose_addresses_split_is_refused() {
    let routes = through(
        ProxyKind::Socks5,
        &[RequestKind::Forwarders],
        &["10.0.0.0/8"],
    );
    let (setting, words) = refused(
        &forwarders(&["tls://dns.example (192.0.2.1, 10.0.0.1)"]),
        &routes,
    );
    assert_eq!(setting, "forwarders[0]");
    assert!(words.contains("splits between two routes"), "{words}");
    // Two plain entries are two targets, each with its own route, so they do not split.
    assert!(read(&forward(&["192.0.2.1", "10.0.0.1"]), &routes).is_ok());
}

/// A name under onion is reached through SOCKS5 alone, in the named form: with addresses it is
/// refused on every route, and named it is refused where its route is direct or HTTP. Break: let a
/// listed onion entry through a proxy, or let a named one through HTTP.
#[test]
fn a_name_under_onion_is_named_and_through_socks5_alone() {
    let listed = forwarders(&["tls://resolver.onion (192.0.2.1)"]);
    for routes in [Routes::direct(), socks()] {
        let (setting, words) = refused(&listed, &routes);
        assert_eq!(setting, "forwarders[0]");
        assert!(
            words.contains("a name under onion with addresses"),
            "{words}"
        );
    }
    let named = forwarders(&["tls://resolver.onion"]);
    let (_, words) = refused(&named, &Routes::direct());
    assert!(
        words.contains("which is reached through Tor alone"),
        "{words}"
    );
    let http = through(ProxyKind::Http, &[RequestKind::Forwarders], &[]);
    let (_, words) = refused(&named, &http);
    assert!(words.contains("reached through Tor alone"), "{words}");
    assert!(!words.contains(NO_LIST), "{words}");
}

/// A refusal shows an entry by its scheme and host, and never its path, which can hold a token.
/// Break: show the entry whole.
#[test]
fn a_refusal_of_a_route_holds_no_path() {
    let http = through(ProxyKind::Http, &[RequestKind::Forwarders], &[]);
    for text in [
        "https://dns.example/TOKENMARK",
        "h3://dns.example/TOKENMARK (192.0.2.1)",
    ] {
        let (_, words) = refused(&forwarders(&[text]), &http);
        assert!(!words.contains("TOKENMARK"), "{words}");
    }
}

// The readers of a set, each with its own test: each passes the routes of its `node.toml`, so
// the named form is made under a SOCKS5 proxy, and refused without one. Each test fails where its
// caller passes `Routes::direct()` in place of the routes of the node. The gate
// of the proxy is open on the thread of the test alone.

const NODE_SOCKS: &str =
    "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_for = [\"forwarders\"]\n";
const SERVER_NAMED: &str = "forwarders = [\"tls://dns.example\"]\n";
const FORWARD_NAMED: &str =
    "[[forward]]\nsuffix = \"lab.example\"\nto = [\"tls://dns.lab.example\"]\n";

fn named_in(server: &Server) -> bool {
    let named = |entry: &Forwarder| matches!(entry, Forwarder::Encrypted(entry) if entry.addresses() == &Addresses::ByProxy);
    server.forwarders().iter().any(named) || server.forwards().iter().any(|f| named(f.first()))
}

/// `check_set`, for the active generation and for one of the history, on the routes of the
/// `node.toml` of the set. A history whose two files disagree is refused.
/// Break: pass `Routes::direct()` in `check_set_as`.
#[test]
fn check_set_routes_by_the_node_of_its_set() {
    let root = Path::new("generations/3");
    for server in [SERVER_NAMED, FORWARD_NAMED] {
        let socks = [("node.toml", NODE_SOCKS), ("server.toml", server)];
        crate::check_set(root, &socks).unwrap();
        crate::check_set_of_history(root, &socks).unwrap();
        let direct = [("node.toml", ""), ("server.toml", server)];
        for check in [crate::check_set, crate::check_set_of_history] {
            let error = check(root, &direct).expect_err(server);
            assert!(error.to_string().contains(NO_LIST), "{error}");
        }
    }
    // A listed entry under onion: refused for the active generation, and passed for one of the
    // history, which a build before this one took and a rollback refuses. The
    // first version of this test refused it for both.
    let onion = [("server.toml", LISTED_ONION)];
    let error = crate::check_set(root, &onion).expect_err("a listed onion entry");
    assert_eq!(error.setting.as_deref(), Some("forwarders[0]"));
    crate::check_set_of_history(root, &onion).unwrap();
}

/// A forwarder under onion with addresses, which a build from before the refusal of a listed
/// `onion` forwarder took.
const LISTED_ONION: &str = "forwarders = [\"tls://resolver.onion (192.0.2.1)\"]\n";

/// A generation of the history keeps passing a listed entry under onion, in the check of its set
/// and of its file, and every other reader refuses it: `check_set`, `check_file`, `load` and
/// `submit`. The other checks of a route still run on the history: a split and QUIC through a
/// proxy are refused there. Break: refuse it for the history, or skip every check of a route
/// there.
#[test]
fn the_history_keeps_a_listed_entry_under_onion() {
    let root = Path::new("generations/3");
    let set = [("server.toml", LISTED_ONION)];
    crate::check_set_of_history(root, &set).unwrap();
    crate::check_file_of_history(Path::new("server.toml"), LISTED_ONION).unwrap();
    assert!(crate::check_set(root, &set).is_err());
    let error = crate::check_file(Path::new("server.toml"), LISTED_ONION).expect_err("active");
    assert!(
        error.to_string().contains("under onion with addresses"),
        "{error}"
    );
    let quic = forwarders(&["quic://resolver.onion (192.0.2.1)"]);
    let error =
        routed(unrouted(&quic), &socks(), Judged::History).expect_err("QUIC through a proxy");
    assert!(
        error.to_string().contains("a proxy carries TCP alone"),
        "{error}"
    );
    let split = through(
        ProxyKind::Socks5,
        &[RequestKind::Forwarders],
        &["10.0.0.0/8"],
    );
    let listed = forwarders(&["tls://resolver.onion (192.0.2.1, 10.0.0.1)"]);
    let error = routed(unrouted(&listed), &split, Judged::History).expect_err("a split");
    assert!(
        error.to_string().contains("splits between two routes"),
        "{error}"
    );
    assert!(routed(unrouted(LISTED_ONION), &socks(), Judged::History).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    std::fs::write(roots.config.path.join("server.toml"), LISTED_ONION).unwrap();
    let error = crate::load(&roots).expect_err("load refuses it");
    assert_eq!(error.setting.as_deref(), Some("forwarders[0]"));
    std::fs::write(roots.config.path.join("server.toml"), "").unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    let before = manager.generations().current().unwrap();
    let refused = manager
        .submit(command("onion", replace("server.toml", LISTED_ONION)), 100)
        .expect_err("submit refuses it");
    assert!(
        refused.to_string().contains("under onion with addresses"),
        "{refused}"
    );
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// An entry with no list on a route that is not SOCKS5, where a SOCKS5 proxy covers the
/// forwarders, keeps the words of today, whatever else it holds: its name in the bypass list, or
/// on this machine, in `forwarders` and in a `to`. Break: make the named form
/// before the route is selected.
#[test]
fn an_entry_with_no_list_on_a_direct_route_keeps_its_refusal_under_socks5() {
    let bypassed = through(ProxyKind::Socks5, &[RequestKind::Forwarders], &["example"]);
    for (text, routes) in [
        ("tls://dns.example:53", &bypassed),
        ("tls://dns.example", &bypassed),
        ("tls://localhost:53", &socks()),
        ("tls://localhost", &socks()),
        // A path that does not read is checked where the entry is made, on SOCKS5 alone.
        ("https://dns.example", &bypassed),
        ("tls://dns.example/path", &bypassed),
        ("https://localhost", &socks()),
        ("tls://localhost/path", &socks()),
    ] {
        let (setting, words) = refused(&forwarders(&[text]), routes);
        assert_eq!(setting, "forwarders[0]", "{text}");
        assert!(words.contains(NO_LIST), "{text}: {words}");
        let (setting, words) = refused(&forward(&[text]), routes);
        assert_eq!(setting, "forward[0].to[0]", "{text}");
        assert!(words.contains(NO_LIST), "{text}: {words}");
    }
    // Control: the same faults on a SOCKS5 route say themselves, in both lists.
    for (text, fault) in [
        ("tls://dns.example:53", "names port 53"),
        ("https://dns.example", "has no path"),
        (
            "tls://dns.example/path",
            "has a path, and a tls entry has none",
        ),
    ] {
        let (_, words) = refused(&forwarders(&[text]), &socks());
        assert!(words.contains(fault), "{text}: {words}");
        let (_, words) = refused(&forward(&[text]), &socks());
        assert!(words.contains(fault), "{text}: {words}");
    }
}

/// The check that each list holds one kind and the count of its addresses run after the routes,
/// so a file with one of those faults and a later one is refused for the later one, and a file
/// with one fault for that fault. Break: move the two checks back into the read
/// of the file.
#[test]
fn the_kind_and_the_count_of_a_list_are_checked_after_the_other_keys() {
    let setting = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        Server::validate(raw, Path::new(FILE))
            .expect_err(text)
            .setting
            .unwrap_or_default()
    };
    let mixed = forwarders(&["192.0.2.1", "tls://dns.example (192.0.2.2)"]);
    assert_eq!(setting(&mixed), "forwarders");
    assert_eq!(
        setting(&format!("{mixed}retention_days = 0\n")),
        "retention_days"
    );
    let mixed_to = forward(&["192.0.2.1", "tls://dns.example (192.0.2.2)"]);
    assert_eq!(setting(&mixed_to), "forward[0].to");
    assert_eq!(
        setting(&format!("retention_days = 0\n{mixed_to}")),
        "retention_days"
    );
}

/// The roots of a test under `dir`.
fn roots_in(dir: &Path) -> crate::Roots {
    let decided = |name: &str| crate::roots::Decided {
        path: dir.join(name),
        source: crate::roots::Source::Flag,
    };
    crate::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// `load`, on the routes of the `node.toml` of the config root. Break: pass `Routes::direct()`
/// in `load`.
#[test]
fn load_routes_by_the_node_of_its_root() {
    for server in [SERVER_NAMED, FORWARD_NAMED] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        crate::prepare(&roots).unwrap();
        let config = roots.config.path.clone();
        std::fs::write(config.join("server.toml"), server).unwrap();
        std::fs::write(config.join("node.toml"), NODE_SOCKS).unwrap();
        let loaded = crate::load(&roots).unwrap();
        assert!(named_in(&loaded.server), "{server}");
        std::fs::write(config.join("node.toml"), "").unwrap();
        let error = crate::load(&roots).expect_err(server);
        assert!(error.to_string().contains(NO_LIST), "{error}");
    }
}

fn replace(path: &str, content: &str) -> crate::command::Payload {
    crate::command::Payload::ReplaceFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn command(name: &str, payload: crate::command::Payload) -> crate::command::Command {
    crate::command::Command {
        id: tadoru_core::CommandId::new(name).unwrap(),
        origin: tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        },
        revision: None,
        payload,
    }
}

/// `ConfigManager::submit` and `snapshot_of`, which a start runs, both through `validate`, on
/// the routes of the `node.toml` of the set. A refused change leaves the generation that runs as
/// it was. Break: pass `Routes::direct()` in `validate`.
#[test]
fn submit_and_snapshot_of_route_by_the_node_of_the_set() {
    for (name, server) in [("forwarders", SERVER_NAMED), ("forward", FORWARD_NAMED)] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        crate::prepare(&roots).unwrap();
        let manager = crate::ConfigManager::open(&roots).unwrap();
        let both = crate::command::Payload::Batch(vec![
            replace("node.toml", NODE_SOCKS),
            replace("server.toml", server),
        ]);
        manager
            .submit(command(&format!("{name}-socks"), both), 100)
            .unwrap();
        let current = manager
            .generations()
            .current()
            .unwrap()
            .expect("a generation");
        let snapshot = manager.snapshot_of(current).unwrap();
        assert!(named_in(&snapshot.server), "{server}");

        // The node without its proxy, beside the named entry: refused, and the generation stays.
        let refused = {
            manager.submit(
                command(&format!("{name}-direct"), replace("node.toml", "")),
                200,
            )
        }
        .expect_err(server);
        assert!(refused.to_string().contains(NO_LIST), "{refused}");
        assert_eq!(manager.generations().current().unwrap(), Some(current));
    }
}

/// A running generation that a build from before the refusal of a listed `onion` forwarder left
/// with a listed entry under onion still starts: `snapshot_of`, which a start runs, serves the
/// entry and logs the warning with its way out. The next change that keeps the entry is refused,
/// the change that takes it out passes, and a rollback to the generation that held it is refused.
/// Break: judge the running generation as a new one, drop the warning, or let a change keep the
/// entry.
#[test]
fn a_running_generation_with_a_listed_onion_entry_starts_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    older_build::with(|| {
        manager.submit(command("older", replace("server.toml", LISTED_ONION)), 100)
    })
    .unwrap();
    let running = manager
        .generations()
        .current()
        .unwrap()
        .expect("a generation");

    let mut started = None;
    let logged = crate::zones::tests::logged(|| started = Some(manager.snapshot_of(running)));
    let snapshot = started.unwrap().expect("the running generation starts");
    let [Forwarder::Encrypted(entry)] = snapshot.server.forwarders() else {
        panic!("{:?}", snapshot.server.forwarders());
    };
    assert_eq!(entry.name().to_string(), "resolver.onion");
    assert!(
        logged.contains("a forwarder under onion with addresses is served as before"),
        "{logged}"
    );
    assert!(
        logged.contains("forwarders[0]") && logged.contains("take it out"),
        "{logged}"
    );

    // A change of another file keeps the entry, and is refused; the generation stays.
    let kept = manager
        .submit(
            command("kept", replace("node.toml", "name = \"dns1\"\n")),
            200,
        )
        .expect_err("a change that keeps the entry");
    assert!(
        kept.to_string().contains("under onion with addresses"),
        "{kept}"
    );
    assert_eq!(manager.generations().current().unwrap(), Some(running));
    // The way out: the entry taken out.
    manager
        .submit(command("out", replace("server.toml", "")), 300)
        .unwrap();
    // A rollback to the generation that held it is refused.
    let back = manager
        .submit(
            command("back", crate::command::Payload::Rollback { to: running }),
            400,
        )
        .expect_err("a rollback to the entry");
    assert!(
        back.to_string().contains("under onion with addresses"),
        "{back}"
    );
}

/// The server of `text` with its routes left to the check of the set, judged as `judged`.
fn deferred(text: &str, judged: Judged) -> Result<Server, ConfigError> {
    routed_by(unrouted(text), Routing::Deferred, judged)
}

/// With the routes deferred, an entry with no list is the named form, in `forwarders` and in a
/// `to`, and no route is judged: a listed QUIC entry and a split pass, which a SOCKS5 route for
/// the forwarders refuses. Break: read `Routing::Deferred` as the direct routes, or select a
/// route.
#[test]
fn deferred_routes_make_the_named_form_and_judge_no_route() {
    for text in [
        forwarders(&["tls://dns.example"]),
        forward(&["tls://dns.example"]),
    ] {
        let server = deferred(&text, Judged::New).unwrap();
        let entry = match server.forwarders().first() {
            Some(entry) => entry.clone(),
            None => server.forwards().iter().next().unwrap().first().clone(),
        };
        let Forwarder::Encrypted(entry) = entry else {
            panic!("{text}: a plain destination");
        };
        assert_eq!(entry.addresses(), &Addresses::ByProxy, "{text}");
        // The control: on the direct routes the same text keeps the refusal of today.
        assert!(read(&text, &Routes::direct()).is_err(), "{text}");
    }
    let quic = forwarders(&["quic://dns.example (192.0.2.1)"]);
    assert!(read(&quic, &socks()).is_err());
    assert!(deferred(&quic, Judged::New).is_ok());
    let split = forwarders(&["tls://dns.example (192.0.2.1, 10.0.0.1)"]);
    let routes = through(
        ProxyKind::Socks5,
        &[RequestKind::Forwarders],
        &["10.0.0.0/8"],
    );
    assert!(read(&split, &routes).is_err());
    assert!(deferred(&split, Judged::New).is_ok());
}

/// With the routes deferred, every check of an entry that needs no route still runs: the text of
/// the named form, QUIC and HTTP/3 with no list, which no route carries, and a listed entry under
/// `onion` by its judgment. Break: take any text with no list, or drop the judgment.
#[test]
fn deferred_routes_keep_the_checks_that_need_no_route() {
    let (_, words) = {
        let error = deferred(&forwarders(&["tls://dns.example:53"]), Judged::New).unwrap_err();
        (error.setting.clone(), error.to_string())
    };
    assert!(words.contains("names port 53"), "{words}");
    for text in ["quic://dns.example", "h3://dns.example/dns-query"] {
        let error = deferred(&forwarders(&[text]), Judged::New).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("forwarders[0]"), "{text}");
        let words = error.to_string();
        assert!(words.contains("which only a SOCKS5 proxy takes"), "{words}");
        assert!(words.contains("a proxy carries TCP alone"), "{words}");
    }
    let listed = forwarders(&["tls://resolver.onion (192.0.2.1)"]);
    assert!(deferred(&listed, Judged::New).is_err());
    assert!(deferred(&listed, Judged::History).is_ok());
}

/// The check of one file defers the routes, and the check of one file with routes holds them:
/// `check_file` takes a named entry, `check_file_routed` takes it on a SOCKS5 route for the
/// forwarders and refuses it on the direct routes, and refuses a listed QUIC entry on SOCKS5.
/// Break: pass the direct routes in `check_file`, or drop the routes in `check_file_routed`.
#[test]
fn the_check_of_one_file_defers_or_holds_the_routes() {
    let file = Path::new(FILE);
    let named = forwarders(&["tls://dns.example"]);
    crate::check_file(file, &named).expect("deferred");
    crate::check_file_routed(file, &named, &socks()).expect("on SOCKS5");
    let error = crate::check_file_routed(file, &named, &Routes::direct()).unwrap_err();
    assert!(error.to_string().contains(NO_LIST), "{error}");
    let quic = forwarders(&["quic://dns.example (192.0.2.1)"]);
    crate::check_file(file, &quic).expect("no route is judged");
    let error = crate::check_file_routed(file, &quic, &socks()).unwrap_err();
    assert!(
        error.to_string().contains("a proxy carries TCP alone"),
        "{error}"
    );
    // The history and the running generation of a restore defer the routes to their sets.
    crate::check_file_of_history(file, &named).expect("the history");
    crate::check_file_of_running(file, &named).expect("the running generation");
}

/// The routes of a `node.toml`: those of the defaults where the set holds none, those of its text,
/// and an error where the text does not read or its check refuses it, never the direct routes.
/// The error matters: the direct routes take the listed QUIC entry and the
/// split above, which the routes of the node refuse. Break: answer `Routes::direct()` or the
/// defaults for a text that does not read.
#[test]
fn the_routes_of_a_node_are_an_error_where_its_text_does_not_read() {
    let path = Path::new("node.toml");
    let defaults = crate::routes_of_node(None, path).unwrap();
    assert_eq!(defaults, crate::Node::default().routes().clone());
    assert!(defaults.proxy().is_none());
    for text in [
        "outbound_proxy = [",
        "outbound_proxy_for = [\"blocklists\", \"blocklists\"]\n",
        "outbound_proxy_for = 7\n",
    ] {
        let error = crate::routes_of_node(Some(text), path).expect_err(text);
        assert_eq!(error.file, path, "{text}");
    }
    let text = "outbound_proxy = \"socks5://127.0.0.1:9050\"\n\
                outbound_proxy_for = [\"forwarders\"]\n\
                outbound_proxy_bypass = [\"10.0.0.0/8\"]\n";
    let routes = crate::routes_of_node(Some(text), path).unwrap();
    assert_eq!(routes.proxy().map(Proxy::kind), Some(ProxyKind::Socks5));
    let file = Path::new(FILE);
    let quic = forwarders(&["quic://dns.example (192.0.2.1)"]);
    let split = forwarders(&["tls://dns.example (192.0.2.1, 10.0.0.1)"]);
    for text in [&quic, &split] {
        assert!(
            crate::check_file_routed(file, text, &routes).is_err(),
            "{text}"
        );
        assert!(
            crate::check_file_routed(file, text, &Routes::direct()).is_ok(),
            "{text}"
        );
    }
}

/// The value of a setting is read from a text that a write took, with its routes deferred: a
/// named forwarder shows, and so does a listed one under `onion` that an older build took, with
/// no refusal. Break: read the text with `Server::validate`.
#[test]
fn the_value_of_a_setting_shows_a_named_and_a_kept_entry() {
    for entry in ["tls://dns.example", "tls://resolver.onion (192.0.2.1)"] {
        let text = forwarders(&[entry]);
        let value = crate::setting_value_of(FILE, &text, "forwarders")
            .unwrap()
            .unwrap();
        assert_eq!(value.as_array().unwrap()[0].as_str(), Some(entry), "{text}");
    }
}

/// The negative trust anchors of the generation that runs are read with its routes deferred and
/// judged as a text that a write took: a named forwarder under SOCKS5, and a listed one under
/// `onion` that an older build left, keep its anchors. So a change that keeps an entry that ended
/// passes, as it does with no forwarder. Break: read the running `server.toml` with
/// `Server::validate`, whose direct routes refuse the named entry, or judge it as new, which
/// refuses the listed onion entry: each makes the entry that ended look new, and refused.
#[test]
fn the_running_anchors_keep_a_named_and_a_kept_entry() {
    let now: i64 = 1_790_877_600;
    let ended = "[[negative_trust_anchor]]\nsuffix = \"old.example\"\n\
                 until = 2026-09-30T18:00:00Z\n";
    for (name, node, server) in [
        ("named", NODE_SOCKS, SERVER_NAMED),
        ("onion", "", LISTED_ONION),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        crate::prepare(&roots).unwrap();
        std::fs::write(roots.config.path.join("node.toml"), node).unwrap();
        std::fs::write(
            roots.config.path.join("server.toml"),
            format!("{server}{ended}"),
        )
        .unwrap();
        let manager = crate::ConfigManager::open(&roots).unwrap();
        let adopted = older_build::with(|| manager.adopt(now));
        assert!(adopted.unwrap().is_some(), "{name}: a start takes it");
        // The named entry stays, and the listed onion entry is taken out, which a change must do.
        let kept = match name {
            "named" => format!("max_retries = 7\n{server}{ended}"),
            _ => format!("max_retries = 7\n{ended}"),
        };
        manager
            .submit(command(name, replace("server.toml", &kept)), now)
            .unwrap_or_else(|error| panic!("{name}: an entry that ended and stays: {error}"));
    }
}

/// The refusal of a named entry off a SOCKS5 route names the other way out, a SOCKS5 proxy for the
/// forwarders, with both settings, and the refusal of a listed entry under `onion` names the named
/// form and the same settings. An address with no list names neither, because no proxy reaches an
/// address by its name. Break: drop the way out, or add it for an address.
#[test]
fn a_named_entry_off_socks5_names_the_way_through_a_proxy() {
    let way = "outbound_proxy and forwarders in outbound_proxy_for of node.toml";
    let (_, words) = refused(&forwarders(&["tls://dns.example"]), &Routes::direct());
    assert!(words.contains(NO_LIST) && words.contains(way), "{words}");
    let (_, words) = refused(&forwarders(&["tls://192.0.2.1"]), &Routes::direct());
    assert!(words.contains(NO_LIST) && !words.contains(way), "{words}");
    let (_, words) = refused(
        &forwarders(&["tls://resolver.onion (192.0.2.1)"]),
        &Routes::direct(),
    );
    assert!(words.contains("Write it with no addresses"), "{words}");
    assert!(words.contains(way) && !words.contains("later"), "{words}");
}

/// A change of `node.toml` that takes the SOCKS5 route away from a named forwarder is refused, and
/// the generation that runs stays: an empty `outbound_proxy`, `forwarders` taken out of
/// `outbound_proxy_for`, the name put in the bypass list, and the proxy moved to HTTP. Break: check
/// the set against the routes of the node that runs in place of those of the new set.
#[test]
fn a_change_that_takes_the_socks5_route_from_a_named_entry_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    let both = crate::command::Payload::Batch(vec![
        replace("node.toml", NODE_SOCKS),
        replace("server.toml", SERVER_NAMED),
    ]);
    manager.submit(command("socks", both), 100).unwrap();
    let running = manager.generations().current().unwrap();
    let proxy = "outbound_proxy = \"socks5://127.0.0.1:9050\"\n";
    for (name, node) in [
        ("empty", String::new()),
        (
            "kinds",
            format!("{proxy}outbound_proxy_for = [\"blocklists\"]\n"),
        ),
        (
            "bypass",
            format!(
                "{proxy}outbound_proxy_for = [\"forwarders\"]\noutbound_proxy_bypass = [\"example\"]\n"
            ),
        ),
        (
            "http",
            "outbound_proxy = \"http://127.0.0.1:3128\"\noutbound_proxy_for = [\"forwarders\"]\n"
                .to_owned(),
        ),
    ] {
        let refused = manager
            .submit(command(name, replace("node.toml", &node)), 200)
            .expect_err(name);
        let words = refused.to_string();
        assert!(words.contains(NO_LIST), "{name}: {words}");
        assert!(words.contains("forwarders[0]"), "{name}: {words}");
        assert_eq!(manager.generations().current().unwrap(), running, "{name}");
    }
}

/// An unchanged check of a running generation that holds a listed entry under onion reads the
/// settings of that generation for what waits for a restart, and logs no warning: the warning is
/// for a start, and a check under the lock of the applier serves nothing. Break: read the
/// settings as the running generation.
#[test]
fn an_unchanged_check_of_a_listed_onion_entry_logs_no_warning() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    older_build::with(|| {
        manager.submit(command("older", replace("server.toml", LISTED_ONION)), 100)
    })
    .unwrap();
    let running = manager.generations().current().unwrap();
    let mut checked = None;
    let logged = crate::zones::tests::logged(|| {
        checked = Some(
            manager
                .check(
                    &command("again", replace("server.toml", LISTED_ONION)),
                    true,
                    200,
                )
                .outcome,
        );
    });
    match checked.unwrap() {
        Ok(crate::CheckedChange::Unchanged {
            revision,
            settings: Some(_),
            ..
        }) => assert_eq!(Some(revision), running),
        other => panic!("{other:?}"),
    }
    assert!(!logged.contains("served as before"), "{logged}");
    assert!(!logged.contains("WARN"), "{logged}");
}

/// A `node.toml` from `text`.
fn node_of(text: &str) -> crate::Node {
    let raw: crate::raw::Node = toml::from_str(text).unwrap();
    crate::Node::validate(raw, Path::new("node.toml")).unwrap()
}

/// The nodes of the table of `entry_usable`: no proxy, an HTTP proxy and a SOCKS5 proxy for the
/// forwarders, and a SOCKS5 proxy whose bypass holds `10.0.0.0/8` and the name `example`.
fn nodes_of_the_table() -> [(&'static str, crate::Node); 4] {
    [
        ("direct", node_of("")),
        (
            "http",
            node_of(
                "outbound_proxy = \"http://127.0.0.1:3128\"\noutbound_proxy_for = [\"forwarders\"]\n",
            ),
        ),
        ("socks5", node_of(NODE_SOCKS)),
        (
            "bypass",
            node_of(
                "outbound_proxy = \"socks5://127.0.0.1:9050\"\n\
                 outbound_proxy_for = [\"forwarders\"]\n\
                 outbound_proxy_bypass = [\"10.0.0.0/8\", \"example\"]\n",
            ),
        ),
    ]
}

/// `entry_usable` answers as a save of that one entry does, for an encrypted entry with no
/// addresses on a SOCKS5 proxy, on an HTTP proxy and with no proxy, QUIC and HTTP/3 over each, a
/// name under `onion`, a split and an entry that does not read, and each answer is the one that
/// the table writes. The table pins the values, so a rule that both sides lose does not pass.
/// Break: answer `true` for the named form on every route, or ignore the proxy kind for QUIC, or
/// let `entry_usable` read `Routes::direct()`.
#[test]
fn an_entry_is_usable_where_a_save_of_it_passes() {
    let onion = "https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query";
    let onion_listed = format!("{onion} (192.0.2.1)");
    // The entry, and whether it is usable on [direct, http, socks5, bypass].
    let table: [(&str, [bool; 4]); 12] = [
        ("192.0.2.1", [true, true, true, true]),
        ("tcp://192.0.2.1", [true, true, true, true]),
        ("tls://dns.example (192.0.2.1)", [true, true, true, true]),
        ("https://dns.example/dns-query (192.0.2.1)", [true; 4]),
        ("quic://dns.example (192.0.2.1)", [true, false, false, true]),
        (
            "h3://dns.example/dns-query (192.0.2.1)",
            [true, false, false, true],
        ),
        // No addresses: only a SOCKS5 proxy looks the name up. QUIC has no named form.
        ("tls://dns.other", [false, false, true, true]),
        ("quic://dns.other", [false, false, false, false]),
        // A name under onion is reached through Tor alone: with no addresses on SOCKS5, never
        // with addresses.
        (onion, [false, false, true, true]),
        (&onion_listed, [false, false, false, false]),
        // Two addresses that the bypass splits: 10.0.0.1 is direct, 192.0.2.1 is not.
        (
            "tls://dns.other (192.0.2.1, 10.0.0.1)",
            [true, true, true, false],
        ),
        ("not an entry://", [false, false, false, false]),
    ];
    for (name, node) in nodes_of_the_table() {
        let at = ["direct", "http", "socks5", "bypass"]
            .iter()
            .position(|word| *word == name)
            .unwrap();
        for (entry, expected) in table {
            let saved =
                crate::check_file_routed(Path::new(FILE), &forwarders(&[entry]), node.routes())
                    .is_ok();
            assert_eq!(saved, expected[at], "save of {entry} on {name}");
            assert_eq!(
                crate::entry_usable(&node, entry),
                saved,
                "{entry} on {name}"
            );
        }
    }
}

/// A listed entry under `onion` is never usable, on any route, as a save refuses it.
/// Break: judge the entry as `Judged::Running`, which keeps a listed entry under `onion`.
#[test]
fn a_listed_entry_under_onion_is_never_usable() {
    let listed = "https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query (192.0.2.1)";
    for (name, node) in nodes_of_the_table() {
        assert!(!crate::entry_usable(&node, listed), "{name}");
        assert!(read(&forward(&[listed]), node.routes()).is_err(), "{name}");
    }
}
