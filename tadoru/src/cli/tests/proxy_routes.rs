//! The routes that `tadoru config check`, `apply` and `edit` hold `server.toml` to with the server
//! stopped (`11-console-parity/08-outbound-proxy.md`, task 15).

use super::*;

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
/// `server.toml` with `config::check_file`.
#[test]
fn the_check_with_the_server_stopped_takes_the_routes_of_the_active_generation() {
    let (_dir, roots) = adopted();
    std::fs::write(roots.config.path.join("node.toml"), "outbound_proxy = [").unwrap();
    let manager = manager_of(&roots);
    let node = node_in_force(&manager, &roots.config.path).expect("the active generation");
    assert_eq!(node.routes(), config::Node::default().routes());
    let error = check_file_stopped(&manager, &roots, Path::new("server.toml"), NAMED).unwrap_err();
    assert!(error.contains("names no addresses"), "{error}");
    check_file_stopped(&manager, &roots, Path::new("blocking.toml"), "").unwrap();
}

/// With no generation active, the node comes from the `node.toml` of the config root, and from
/// the defaults where it holds none. One there that does not read is an error that names it, never
/// the direct routes (review PW-P-001). Break: answer the defaults for a text that does not read.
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
        config::Node::default().routes()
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
/// the bytes on the disk (reviews PW-X-102 and PW-A-104). Break: read the generation with
/// `Generations::files`, or take the defaults where it holds no `node.toml`.
#[test]
fn a_damaged_node_of_the_active_generation_is_refused() {
    for deleted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let roots = prepared(dir.path());
        std::fs::write(roots.config.path.join("node.toml"), "name = \"dns1\"\n").unwrap();
        assert!(manager_of(&roots).adopt(100).unwrap().is_some());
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
/// is valid, whatever the routes of this one (review PW-X-103). Break: hold the file to the routes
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
/// refuses a named forwarder that the active routes do not take (review PW-Z-003). With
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
