//! The routes that `tadoru config check`, `apply` and `edit` hold `server.toml` to with the server
//! stopped.

use super::*;
use crate::cli::acme_command::rotate_account_key;
use crate::cli::blocklist_status::pass_over_offline;
use crate::cli::config_command::apply;
use crate::cli::config_validate::{Alone, check_file_stopped, deferred_check, node_in_force};

/// An encrypted forwarder with no list of addresses, which a SOCKS5 route for the forwarders
/// alone takes.
const NAMED: &str = "forwarders = [\"tls://dns.example\"]\n";

/// The roots of `dir`, prepared, with no generation adopted.
fn prepared(dir: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    // A start makes the lock of the state root and the state file, and the commands take them with
    // no create.
    drop(crate::cli::tests::owned(&roots.state.path));
    state::testing::state_file(&roots.state.path).unwrap();
    roots
}

/// The manager that `tadoru config apply` and `edit` open under their claim.
fn manager_of(roots: &Roots) -> ConfigManager {
    open(roots).expect("the manager opens")
}

/// With the server stopped, `server.toml` is held to the routes of the active generation, not to
/// the `node.toml` of the config root: one there that does not read changes nothing. A named entry
/// on the routes of the defaults keeps the refusal of today, and a file but `server.toml` never
/// reads the routes. Break: read the config root where a generation is active, or check
/// `server.toml` with `settings::check_file`.
#[test]
fn the_check_with_the_server_stopped_takes_the_routes_of_the_active_generation() {
    let (_dir, roots) = adopted();
    std::fs::write(roots.config.path.join("node.toml"), "outbound_proxy = [").unwrap();
    let manager = manager_of(&roots);
    let node = node_in_force(&manager, &roots.config.path).expect("the active generation");
    assert_eq!(node.routes(), settings::Node::default().routes());
    let error = check_file_stopped(&manager, &roots, Path::new("server.toml"), NAMED).unwrap_err();
    assert!(error.contains("names no addresses"), "{error}");
    check_file_stopped(&manager, &roots, Path::new("blocking.toml"), "").unwrap();
}

/// With no generation active, the node comes from the `node.toml` of the config root, and from
/// the defaults where it holds none. One there that does not read is an error that names it, never
/// the direct routes. Break: answer the defaults for a text that does not read.
#[test]
fn with_no_generation_the_routes_come_from_the_config_root() {
    let dir = tempfile::tempdir().unwrap();
    let roots = prepared(dir.path());
    let node = roots.config.path.join("node.toml");
    let _ = std::fs::remove_file(&node);
    let manager = manager_of(&roots);
    assert_eq!(
        node_in_force(&manager, &roots.config.path)
            .unwrap()
            .routes(),
        settings::Node::default().routes()
    );
    std::fs::write(&node, "outbound_proxy_for = [\"acme\", \"acme\"]\n").unwrap();
    let error = node_in_force(&manager, &roots.config.path).unwrap_err();
    assert!(error.contains("node.toml"), "{error}");
    let error = check_file_stopped(&manager, &roots, Path::new("server.toml"), "").unwrap_err();
    assert!(error.contains("node.toml"), "{error}");
}

/// The `node.toml` of the active generation, which a test damages.
fn active_node_file(roots: &Roots) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let generations = config::Generations::new(&roots.state.path);
    let revision = generations.current().unwrap().expect("a generation");
    let directory = generations.directory(revision);
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    let file = directory.join("node.toml");
    if file.exists() {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    file
}

/// An active generation whose `node.toml` is gone, or holds other bytes than the ones its manifest
/// records, is refused by the stopped check of `server.toml`, and never read as the defaults or as
/// the bytes on the disk. Break: read the generation with
/// `Generations::files`, or take the defaults where it holds no `node.toml`.
#[test]
fn a_damaged_node_of_the_active_generation_is_refused() {
    for deleted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let roots = prepared(dir.path());
        std::fs::write(roots.config.path.join("node.toml"), "name = \"dns1\"\n").unwrap();
        assert!(
            manager_of(&roots)
                .adopt(UnixSeconds::new(100))
                .unwrap()
                .is_some()
        );
        let file = active_node_file(&roots);
        match deleted {
            true => std::fs::remove_file(&file).unwrap(),
            false => std::fs::write(&file, b"name = \"dns2\"\n").unwrap(),
        }
        let error = check_file_stopped(&manager_of(&roots), &roots, Path::new("server.toml"), "")
            .unwrap_err();
        assert!(error.contains("node.toml"), "{deleted}: {error}");
    }
}

/// `tadoru config check --alone` checks the file alone, with its routes deferred, as the check of
/// a file that goes to a running server does: a named forwarder of a `server.toml` of another node
/// is valid, whatever the routes of this one. Break: hold the file to the routes
/// of the active generation.
#[test]
fn a_check_alone_defers_the_routes() {
    let (dir, roots) = adopted();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, NAMED).unwrap();
    let problem = validate(&file, &roots, false, true).problem();
    assert!(problem.is_none(), "{problem:?}");
}

/// With the server stopped, `tadoru config check` of `server.toml` with no `--alone` checks the
/// file alone, says that the routes of the forwarders wait for the write, and the write then
/// refuses a named forwarder that the active routes do not take. With
/// `--alone`, and for any other file, it says nothing of them. Break: drop the words, or hold the
/// write to no routes.
#[test]
fn a_stopped_check_says_that_the_write_checks_the_routes() {
    let (dir, roots) = adopted();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, NAMED).unwrap();
    let problem = validate(&file, &roots, false, false).problem();
    assert!(problem.is_none(), "{problem:?}");
    let no_server = Alone::NoServer(roots.runtime.path.join(crate::socket::SOCKET));
    let note = deferred_check(&file, &no_server).expect("the words of the routes");
    assert!(note.contains("The write checks them"), "{note}");
    assert_eq!(deferred_check(&file, &Alone::Asked), None);
    assert_eq!(
        deferred_check(&dir.path().join("blocking.toml"), &no_server),
        None
    );
    let refused = apply(&roots, file.to_str().unwrap(), None).expect_err("the write refuses it");
    assert!(refused.contains("names no addresses"), "{refused}");
}

/// The roots of `dir`, whose active generation holds `node` and `server`, adopted as a first start
/// adopts them, with the config root left as it was adopted.
fn adopted_with(dir: &Path, node: &str, server: &str) -> Roots {
    let roots = prepared(dir);
    std::fs::write(roots.config.path.join("node.toml"), node).unwrap();
    std::fs::write(roots.config.path.join("server.toml"), server).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    assert!(manager.adopt(UnixSeconds::new(100)).unwrap().is_some());
    roots
}

/// A node with a SOCKS5 proxy at `at` for every kind of request, with the user `dns`, and `more`.
fn socks_node(at: std::net::SocketAddr, more: &str) -> String {
    format!(
        "outbound_proxy = \"socks5://{at}\"\n\
         outbound_proxy_for = [\"blocklists\", \"acme\", \"updates\", \"forwarders\"]\n\
         outbound_proxy_user = \"dns\"\n{more}"
    )
}

/// With the server stopped, a named forwarder is checked against the SOCKS5 proxy of the active
/// generation, which takes it, whatever the checkout says, and an active generation with no proxy
/// refuses it under a checkout with one. Break: read the routes of the
/// checkout.
#[test]
fn the_check_takes_a_named_forwarder_under_the_proxy_of_the_active_generation() {
    let file = Path::new("server.toml");
    let dir = tempfile::tempdir().unwrap();
    let node = socks_node(([127, 0, 0, 1], 9050).into(), "");
    let roots = adopted_with(dir.path(), &node, NAMED);
    std::fs::write(roots.config.path.join("node.toml"), "").unwrap();
    check_file_stopped(&manager_of(&roots), &roots, file, NAMED)
        .expect("the active proxy takes it");

    let dir = tempfile::tempdir().unwrap();
    let roots = adopted_with(dir.path(), "", "");
    std::fs::write(roots.config.path.join("node.toml"), &node).unwrap();
    let error = check_file_stopped(&manager_of(&roots), &roots, file, NAMED).unwrap_err();
    assert!(error.contains("names no addresses"), "{error}");
}

/// Two fake SOCKS5 proxies on a runtime of their own, A and B, which tunnel to a port that answers
/// nothing, and the runtime, which must outlive them.
fn two_proxies() -> (
    tokio::runtime::Runtime,
    resolver::testing::proxy::Fake,
    resolver::testing::proxy::Fake,
) {
    use resolver::testing::proxy::{Answer, Fake};
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let nowhere: std::net::SocketAddr = ([127, 0, 0, 1], 9).into();
    let (a, b) = runtime.block_on(async {
        (
            Fake::socks(nowhere, Answer::Tunnel, std::time::Duration::ZERO).await,
            Fake::socks(nowhere, Answer::Tunnel, std::time::Duration::ZERO).await,
        )
    });
    (runtime, a, b)
}

/// The ACME settings of a node whose authority is `ca.invalid`.
const ACME: &str = "acme_terms_agreed = true\ntls_listen = [\"127.0.0.1:853\"]\n\
                    acme_http_listen = [\"127.0.0.1:80\"]\nacme_names = [\"dns.example.com\"]\n\
                    acme_directory = \"https://ca.invalid/directory\"\n";

/// The password of the proxy, written into `secrets/node/` of `roots` as the store writes it.
fn stored(roots: &Roots, value: &str) {
    let files = crate::secrets::Files::new(roots.state.path.clone());
    assert!(matches!(
        files.write(
            tadoru_core::NodeSecret::OutboundProxyPassword,
            &tadoru_core::Secret::new(value)
        ),
        crate::secrets::Outcome::Committed { .. }
    ));
}

/// `tadoru acme rotate-account-key` with the server stopped, where the active generation names
/// proxy A and the checkout proxy B: its request goes through A, by the name and port of the
/// authority, with the user and the stored password, and B is asked nothing. With a password that
/// does not read, A is asked nothing either, and the words say why.
/// Break: build the way with `Way::direct()` (A is asked nothing), or from the checkout (B is
/// asked).
#[test]
fn a_stopped_rotation_takes_the_routes_of_the_active_generation_and_the_stored_password() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_runtime, a, b) = two_proxies();
    let dir = tempfile::tempdir().unwrap();
    let roots = adopted_with(dir.path(), &socks_node(a.address, ACME), "");
    std::fs::write(
        roots.config.path.join("node.toml"),
        socks_node(b.address, ACME),
    )
    .unwrap();
    let (_, key) = acme::jws::AccountKey::generate().unwrap();
    acme::store::Store::new(&roots.state.path)
        .save_account_key("https://ca.invalid/directory", &key)
        .unwrap();
    stored(&roots, "right");

    let problem = rotate_account_key(&roots).expect_err("the authority answers nothing");
    let asked = a.asked();
    assert!(!asked.is_empty(), "proxy A was asked nothing: {problem}");
    for request in &asked {
        assert_eq!(request.kind, Some(3), "{request:?}");
        assert_eq!(request.address, b"ca.invalid");
        assert_eq!(request.port, 443);
        let (user, password) = request.login.clone().expect("a login");
        assert!(user.is("dns") && password.is("right"));
    }
    assert_eq!(b.accepted(), 0, "proxy B was asked");

    let file = roots
        .state
        .path
        .join("secrets/node/outbound_proxy_password");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = a.accepted();
    let problem = rotate_account_key(&roots).expect_err("the password does not read");
    assert!(problem.contains("unreadable"), "{problem}");
    assert_eq!(a.accepted(), before, "proxy A was asked");
    assert_eq!(b.accepted(), 0, "proxy B was asked");
}

/// `tadoru blocklist refresh` with the server stopped, where the active generation names proxy A
/// and the checkout proxy B: the fetch of the list goes through A, by the name and port of its
/// URL, and B is asked nothing. Break: build the snapshot of the pass with
/// `Node::default()` (A is asked nothing), or from the checkout (B is asked).
#[test]
fn a_stopped_list_refresh_takes_the_routes_of_the_active_generation() {
    let (_runtime, a, b) = two_proxies();
    let dir = tempfile::tempdir().unwrap();
    let roots = adopted_with(dir.path(), &socks_node(a.address, ""), "");
    std::fs::write(
        roots.config.path.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\nurl = \"https://list.invalid/l.txt\"\n",
    )
    .unwrap();
    let manager = open(&roots).unwrap();
    let command = config::Command {
        id: config::CommandId::new("lists").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: String::from(
                "[[source]]\nid = \"ours\"\nurl = \"https://list.invalid/l.txt\"\n",
            ),
        },
    };
    manager.submit(command, UnixSeconds::new(200)).unwrap();
    drop(manager);
    std::fs::write(
        roots.config.path.join("node.toml"),
        socks_node(b.address, ""),
    )
    .unwrap();
    stored(&roots, "right");

    let id = blocklist::SourceId::new("ours").unwrap();
    let _ = pass_over_offline(&roots, &id, None);
    let asked = a.asked();
    assert!(!asked.is_empty(), "proxy A was asked nothing");
    for request in &asked {
        assert_eq!(request.kind, Some(3), "{request:?}");
        assert_eq!(request.address, b"list.invalid");
        assert_eq!(request.port, 443);
    }
    assert_eq!(b.accepted(), 0, "proxy B was asked");
}

/// The stopped rotation and the stopped refresh, with the state root swapped for another
/// installation at a hook: after the read of the routes (`at_opens` false), or after the opens of
/// the databases, which SQLite makes by a resolved path (`at_opens` true).
fn swapped(at_opens: bool) {
    for rotation in [true, false] {
        let (_runtime, a, b) = two_proxies();
        let dir = tempfile::tempdir().unwrap();
        let more = match rotation {
            true => ACME,
            false => "",
        };
        let roots = adopted_with(dir.path(), &socks_node(a.address, more), "");
        stored(&roots, "right");
        if rotation {
            let (_, key) = acme::jws::AccountKey::generate().unwrap();
            acme::store::Store::new(&roots.state.path)
                .save_account_key("https://ca.invalid/directory", &key)
                .unwrap();
        } else {
            let manager = open(&roots).unwrap();
            let command = config::Command {
                id: config::CommandId::new("lists").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: PathBuf::from("blocking.toml"),
                    content: String::from(
                        "[[source]]\nid = \"ours\"\nurl = \"https://list.invalid/l.txt\"\n",
                    ),
                },
            };
            manager.submit(command, UnixSeconds::new(200)).unwrap();
        }
        // Another installation, with another proxy and another password, which the swap puts at
        // the path of the state root.
        let other = tempfile::tempdir().unwrap();
        let swapped = adopted_with(other.path(), &socks_node(b.address, more), "");
        stored(&swapped, "wrong");
        let (path, moved, put) = (
            roots.state.path.clone(),
            dir.path().join("a"),
            swapped.state.path.clone(),
        );
        let swap: Box<dyn FnOnce()> = Box::new(move || {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::rename(&put, &path).unwrap();
        });
        match at_opens {
            true => AFTER_THE_OPENS.with(|hook| *hook.borrow_mut() = Some(swap)),
            false => AFTER_THE_ROUTES.with(|hook| *hook.borrow_mut() = Some(swap)),
        }
        let said = match rotation {
            true => rotate_account_key(&roots).map(drop),
            false => pass_over_offline(&roots, &blocklist::SourceId::new("ours").unwrap(), None)
                .map(drop),
        };
        if at_opens {
            let problem = said.expect_err("the swap is refused");
            assert!(
                problem.contains("moved while this ran"),
                "{rotation}: {problem}"
            );
            assert!(!problem.contains("/proc/self/fd"), "{problem}");
            assert_eq!(a.accepted(), 0, "{rotation}: proxy A was asked");
            assert_eq!(b.accepted(), 0, "{rotation}: proxy B was asked");
            continue;
        }
        let asked = a.asked();
        assert!(
            !asked.is_empty(),
            "{rotation}: proxy A was asked nothing: {said:?}"
        );
        for request in &asked {
            let (_, password) = request.login.clone().expect("a login");
            assert!(
                password.is("right"),
                "{rotation}: the password of the other root"
            );
        }
        assert_eq!(b.accepted(), 0, "{rotation}: proxy B was asked");
    }
}

/// A swap of the state root after the routes are read and before the password is: the stopped
/// rotation and the stopped refresh still send the password of the installation whose routes they
/// read, because the files go through the descriptor of the root that they held from the start.
/// Break: read the password, or open a store, by `roots.state.path`.
#[test]
fn a_stopped_command_sends_the_password_of_the_root_whose_routes_it_read() {
    swapped(false);
}

/// A swap of the state root by the time the databases of the claim and of the manager are open:
/// the command refuses, names the path it was given, and asks no proxy, because those opens went
/// by a path that may name the other installation. Break: drop `Held::verify`.
#[test]
fn a_stopped_command_refuses_a_root_swapped_during_its_opens() {
    swapped(true);
}
