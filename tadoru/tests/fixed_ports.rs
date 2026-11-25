//! No test binds a fixed port on a loopback or wildcard address. Two test runs at once, such as
//! two lanes, would take the same port, and one of them would fail with "Address already in use".
//! A test takes port 0 and reads the port back from the socket that it holds, or, where a
//! snapshot must name the address before the server binds it, asks `free_address` of the
//! listener tests, which keeps a lock on each port across processes.
//!
//! The scan reads each Rust file that git tracks, or walks the tree where there is no git. A line
//! is a fault where it has:
//!
//! - a bind or listen call (`bind(`, `Listener`, `UdpSocket`) with an address that has a port
//!   other than 0, as a string (`"127.0.0.1:5300"`) or as a tuple (`([127, 0, 0, 1], 5300)`);
//! - or, in an integration test that starts the binary, a `listen` setting with such an address.
//!
//! A line of a config parse test that never binds, such as `listen = ["127.0.0.1:5300"]` in a
//! unit test of the parser, is not a fault: the scan looks at binds, and at the settings only
//! where a test starts the server itself. A line that is a comment is left out. The few binds that
//! stay are in `ALLOWED`, each with why.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The binds of a fixed port that stay, each with why.
const ALLOWED: [(&str, &str, &str); 3] = [
    (
        "crates/resolver/src/client/proxied/named.rs",
        "127.0.0.1:53",
        "a fake DNS server inside a new network namespace of the test, which no other run sees",
    ),
    (
        "crates/acme/tests/pebble.rs",
        "127.0.0.1:500",
        "the ports that the Pebble test server is told to validate on; the test is ignored and runs by hand",
    ),
    (
        "tadoru/tests/update_check_start.rs",
        "127.0.0.1:5301",
        "a server inside a new network namespace of the test, which no other run sees",
    ),
];

/// The repository root, one folder above the crate `tadoru`.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate tadoru has a parent folder")
        .to_path_buf()
}

/// The Rust files of the repository, as paths from its root.
fn sources(root: &Path) -> Vec<PathBuf> {
    let listed = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--", "*.rs"])
        .output();
    if let Ok(listed) = listed
        && listed.status.success()
    {
        return String::from_utf8_lossy(&listed.stdout)
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .filter(|path| root.join(path).is_file())
            .collect();
    }
    let mut found = Vec::new();
    let mut folders = vec![PathBuf::new()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(root.join(&folder)).unwrap().flatten() {
            let path = folder.join(entry.file_name());
            let name = entry.file_name();
            if entry.file_type().unwrap().is_dir() {
                if name != "target" && name != ".git" && name != "node_modules" {
                    folders.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    found
}

/// The hosts that a test binds on.
const HOSTS: [&str; 5] = ["127.0.0.1", "[::1]", "localhost", "0.0.0.0", "[::]"];

/// Whether `text` holds a host, a colon and a port other than 0, as in `127.0.0.1:5300`.
fn has_fixed_address(text: &str) -> bool {
    HOSTS.iter().any(|host| {
        text.match_indices(host).any(|(at, _)| {
            let Some(rest) = text[at + host.len()..].strip_prefix(':') else {
                return false;
            };
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            digits > 0 && rest[..digits].bytes().any(|digit| digit != b'0')
        })
    })
}

/// Whether `text` holds the tuple `([127, 0, 0, 1], 5300)` or `("127.0.0.1", 5300)` with a port
/// other than 0.
fn has_fixed_tuple(text: &str) -> bool {
    [
        "[127, 0, 0, 1], ",
        "\"127.0.0.1\", ",
        "Ipv4Addr::LOCALHOST, ",
    ]
    .iter()
    .any(|head| {
        text.match_indices(head).any(|(at, _)| {
            let rest = &text[at + head.len()..];
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            digits > 0 && rest[..digits].bytes().any(|digit| digit != b'0')
        })
    })
}

/// Whether `line` binds a fixed port. `integration` is true for a test of `tadoru/tests`, which
/// starts the server from a file of settings.
fn binds_a_fixed_port(line: &str, integration: bool) -> bool {
    if line.trim_start().starts_with("//") {
        return false;
    }
    let binding = line.contains("bind(") || line.contains("Listener") || line.contains("UdpSocket");
    let setting = integration && line.contains("listen");
    (binding || setting) && (has_fixed_address(line) || (binding && has_fixed_tuple(line)))
}

/// The faults of `text` of the file `path`, as `path:line: text`.
fn faults(path: &str, text: &str) -> Vec<String> {
    let integration = path.starts_with("tadoru/tests/");
    text.lines()
        .enumerate()
        .filter(|(_, line)| binds_a_fixed_port(line, integration))
        .filter(|(_, line)| {
            !ALLOWED
                .iter()
                .any(|(file, needle, _)| *file == path && line.contains(needle))
        })
        .map(|(number, line)| format!("{path}:{}: {}", number + 1, line.trim()))
        .collect()
}

/// No file binds a fixed port.
#[test]
fn no_test_binds_a_fixed_port() {
    let root = root();
    let mut found = Vec::new();
    for path in sources(&root) {
        let name = path.to_string_lossy().replace('\\', "/");
        // This file holds each pattern as a sample.
        if name == "tadoru/tests/fixed_ports.rs" {
            continue;
        }
        let text = std::fs::read_to_string(root.join(&path)).unwrap_or_default();
        found.extend(faults(&name, &text));
    }
    assert!(
        found.is_empty(),
        "these lines bind a fixed port, and two test runs at once would fail with \"Address \
         already in use\". Bind port 0 and read the port back, or take `free_address`:\n{}",
        found.join("\n")
    );
}

/// The matcher flags each way to bind a fixed port, and none of the lines that never bind.
#[test]
fn the_matcher_reads_binds_and_nothing_else() {
    for fault in [
        r#"let socket = UdpSocket::bind("127.0.0.1:5300").unwrap();"#,
        r#"let held = TcpListener::bind("[::1]:8080").await.unwrap();"#,
        r#"let held = std::net::TcpListener::bind(("127.0.0.1", 9000)).unwrap();"#,
        "let held = UdpSocket::bind(([127, 0, 0, 1], 5353)).unwrap();",
        r#"let held = TcpListener::bind("0.0.0.0:853").unwrap();"#,
        r#"let held = TcpListener::bind("localhost:3000").unwrap();"#,
    ] {
        assert!(binds_a_fixed_port(fault, false), "{fault}");
    }
    assert!(binds_a_fixed_port(
        r#"        "listen = [\"127.0.0.1:5301\"]\n","#,
        true
    ));
    for clean in [
        r#"let socket = UdpSocket::bind("127.0.0.1:0").unwrap();"#,
        "let held = UdpSocket::bind(([127, 0, 0, 1], 0)).unwrap();",
        r#"let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();"#,
        r#"let held = TcpListener::bind("[::]:0").unwrap();"#,
        r#"let node = node_from("listen = [\"127.0.0.1:5300\"]\n");"#,
        r#"let target = "127.0.0.1:53".parse().unwrap();"#,
        r#"    // A server on 127.0.0.1:53 with UdpSocket::bind("127.0.0.1:53")"#,
        "let held = UdpSocket::bind(address).unwrap();",
    ] {
        assert!(!binds_a_fixed_port(clean, false), "{clean}");
    }
    assert!(!binds_a_fixed_port(
        r#"        "listen = [\"127.0.0.1:0\"]\n","#,
        true
    ));
}

/// An entry of the allow list is read at the line that it allows, and a line of another file
/// that looks alike is a fault.
#[test]
fn the_allow_list_names_one_file() {
    let line = r#"let udp = tokio::net::UdpSocket::bind("127.0.0.1:53").await.unwrap();"#;
    assert!(faults("crates/resolver/src/client/proxied/named.rs", line).is_empty());
    assert_eq!(faults("crates/server/src/udp.rs", line).len(), 1);
    for (file, _, _) in ALLOWED {
        assert!(root().join(file).is_file(), "{file} is listed and gone");
    }
}
