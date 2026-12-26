//! The tests of the routes of a forwarder that drive a manager: a load, a submit, a start and a
//! check, with a listed entry under `onion`.

use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use tadoru_core::{Addresses, Bypass, Forwarder, Proxy, ProxyKind, RequestKind, Routes};

use settings::cross_file::{Judged, routed};
use settings::server::{Server, Unrouted};

/// A generation of the history keeps passing a listed entry under onion, in the check of its set
/// and of its file, and every other reader refuses it: `check_set`, `check_file`, `load` and
/// `submit`. The other checks of a route still run on the history: a split and QUIC through a
/// proxy are refused there. Break: refuse it for the history, or skip every check of a route
/// there.
#[test]
fn the_history_keeps_a_listed_entry_under_onion() {
    let root = Path::new("generations/3");
    let set = [("server.toml", LISTED_ONION)];
    settings::check_set_of_history(root, &set).unwrap();
    settings::check_file_of_history(Path::new("server.toml"), LISTED_ONION).unwrap();
    assert!(settings::check_set(root, &set).is_err());
    let error = settings::check_file(Path::new("server.toml"), LISTED_ONION).expect_err("active");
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
        .submit(
            command("onion", replace("server.toml", LISTED_ONION)),
            UnixSeconds::new(100),
        )
        .expect_err("submit refuses it");
    assert!(
        refused.to_string().contains("under onion with addresses"),
        "{refused}"
    );
    assert_eq!(manager.generations().current().unwrap(), before);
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
            .submit(
                command(&format!("{name}-socks"), both),
                UnixSeconds::new(100),
            )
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
                UnixSeconds::new(200),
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
#[cfg(debug_assertions)]
#[test]
fn a_running_generation_with_a_listed_onion_entry_starts_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    crate::testing::as_older_build(|| {
        manager.submit(
            command("older", replace("server.toml", LISTED_ONION)),
            UnixSeconds::new(100),
        )
    })
    .unwrap();
    let running = manager
        .generations()
        .current()
        .unwrap()
        .expect("a generation");

    let mut started = None;
    let logged = crate::testing::logged(|| started = Some(manager.snapshot_of(running)));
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
            UnixSeconds::new(200),
        )
        .expect_err("a change that keeps the entry");
    assert!(
        kept.to_string().contains("under onion with addresses"),
        "{kept}"
    );
    assert_eq!(manager.generations().current().unwrap(), Some(running));
    // The way out: the entry taken out.
    manager
        .submit(
            command("out", replace("server.toml", "")),
            UnixSeconds::new(300),
        )
        .unwrap();
    // A rollback to the generation that held it is refused.
    let back = manager
        .submit(
            command("back", crate::command::Payload::Rollback { to: running }),
            UnixSeconds::new(400),
        )
        .expect_err("a rollback to the entry");
    assert!(
        back.to_string().contains("under onion with addresses"),
        "{back}"
    );
}

/// The negative trust anchors of the generation that runs are read with its routes deferred and
/// judged as a text that a write took: a named forwarder under SOCKS5, and a listed one under
/// `onion` that an older build left, keep its anchors. So a change that keeps an entry that ended
/// passes, as it does with no forwarder. Break: read the running `server.toml` with
/// `Server::validate`, whose direct routes refuse the named entry, or judge it as new, which
/// refuses the listed onion entry: each makes the entry that ended look new, and refused.
#[cfg(debug_assertions)]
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
        let adopted = crate::testing::as_older_build(|| manager.adopt(UnixSeconds::new(now)));
        assert!(adopted.unwrap().is_some(), "{name}: a start takes it");
        // The named entry stays, and the listed onion entry is taken out, which a change must do.
        let kept = match name {
            "named" => format!("max_retries = 7\n{server}{ended}"),
            _ => format!("max_retries = 7\n{ended}"),
        };
        manager
            .submit(
                command(name, replace("server.toml", &kept)),
                UnixSeconds::new(now),
            )
            .unwrap_or_else(|error| panic!("{name}: an entry that ended and stays: {error}"));
    }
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
    manager
        .submit(command("socks", both), UnixSeconds::new(100))
        .unwrap();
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
            .submit(
                command(name, replace("node.toml", &node)),
                UnixSeconds::new(200),
            )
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
#[cfg(debug_assertions)]
#[test]
fn an_unchanged_check_of_a_listed_onion_entry_logs_no_warning() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    crate::testing::as_older_build(|| {
        manager.submit(
            command("older", replace("server.toml", LISTED_ONION)),
            UnixSeconds::new(100),
        )
    })
    .unwrap();
    let running = manager.generations().current().unwrap();
    let mut checked = None;
    let logged = crate::testing::logged(|| {
        checked = Some(
            manager
                .check(
                    &command("again", replace("server.toml", LISTED_ONION)),
                    true,
                    UnixSeconds::new(200),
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
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

const FORWARD_NAMED: &str =
    "[[forward]]\nsuffix = \"lab.example\"\nto = [\"tls://dns.lab.example\"]\n";

fn named_in(server: &Server) -> bool {
    let named = |entry: &Forwarder| matches!(entry, Forwarder::Encrypted(entry) if entry.addresses() == &Addresses::ByProxy);
    server.forwarders().iter().any(named) || server.forwards().iter().any(|f| named(f.first()))
}

/// A forwarder under onion with addresses, which a build from before the refusal of a listed
/// `onion` forwarder took.
const LISTED_ONION: &str = "forwarders = [\"tls://resolver.onion (192.0.2.1)\"]\n";

const NODE_SOCKS: &str =
    "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_for = [\"forwarders\"]\n";
const SERVER_NAMED: &str = "forwarders = [\"tls://dns.example\"]\n";

/// The words of today for an encrypted entry with no list.
const NO_LIST: &str = "names no addresses. The server never looks a forwarder up";

fn forwarders(entries: &[&str]) -> String {
    let entries: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    format!("forwarders = [{}]\n", entries.join(", "))
}

/// SOCKS5 for the forwarders, as for DNS over Tor.
fn socks() -> Routes {
    through(ProxyKind::Socks5, &[RequestKind::Forwarders], &[])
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

fn unrouted(text: &str) -> Unrouted {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    Server::validate_unrouted(raw, Path::new(FILE)).unwrap()
}

const FILE: &str = "server.toml";
