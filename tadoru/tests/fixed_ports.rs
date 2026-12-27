//! No test binds a fixed port on a loopback or wildcard address. Two test runs at once, such as
//! two lanes, would take the same port, and one of them would fail with "Address already in use".
//! A test takes port 0 and reads the port back from the socket that it holds, or, where a
//! snapshot must name the address before the server binds it, asks `free_address` of the
//! fixtures of the listeners (`listeners::testing`), which keeps a lock on each port across
//! processes.
//!
//! The scan reads each Rust file that git tracks or that is new and not ignored, or walks the tree
//! where there is no git. It reads by statement: the lines up to the next `;`, `{` or `}` at the end
//! of a line, so a call that rustfmt split over lines is seen as one. A statement is a fault where
//! it has:
//!
//! - a bind or listen call (`bind(`, `Listener`, `UdpSocket`) with an address that has a port
//!   other than 0, as a string (`"127.0.0.1:5300"`) or as a tuple (`([127, 0, 0, 1], 5300)`,
//!   `(Ipv4Addr::LOCALHOST, 5300)` and the like);
//!
//! and a line is a fault where, in a test file, it has a `listen` setting with such an address. A
//! test file is a file of `tadoru/tests`, of `crates/*/tests`, or a `tests.rs` or a file under a
//! `tests` folder of a source tree. A line that is a comment is left out.
//!
//! The scan is a text scan and claims no more. It cannot see an address that a test builds on one
//! line and binds on another, a port that a function returns, or a config that leaves `listen`
//! out and so binds the defaults. A setting inside a unit test of a parser is read as one that
//! binds, so a parse test names its address in `ALLOWED`. The few binds that stay are in
//! `ALLOWED` too, each with why.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The binds of a fixed port that stay, each with why. The address is matched with its whole
/// port: `127.0.0.1:53` allows no `127.0.0.1:5300`.
const ALLOWED: [(&str, &str, &str); 4] = [
    (
        "crates/resolver/src/client/proxied/named.rs",
        "127.0.0.1:53",
        "a fake DNS server inside a new network namespace of the test, which no other run sees",
    ),
    (
        "crates/acme/tests/pebble.rs",
        "127.0.0.1:5001",
        "the port that the Pebble test server is told to validate TLS-ALPN-01 on; the test is ignored and runs by hand",
    ),
    (
        "crates/acme/tests/pebble.rs",
        "127.0.0.1:5002",
        "the port that the Pebble test server is told to validate HTTP-01 on; the test is ignored and runs by hand",
    ),
    (
        "tadoru/tests/update_check_start.rs",
        "127.0.0.1:5301",
        "a server inside a new network namespace of the test, which no other run sees",
    ),
];

/// The test files whose `listen` settings are text that a parser, a command or a client reads, and
/// that no server of the test binds, each with why. The binds of these files are still scanned.
const PARSED: [(&str, &str); 13] = [
    (
        "crates/api/tests/regressions.rs",
        "settings that the API stores and reads back; no server serves them",
    ),
    (
        "crates/api/src/zones/tests.rs",
        "the node file of a check of the version of a zone, which the applier reads as text",
    ),
    (
        "crates/config/src/command/journal/acme/tests.rs",
        "the node file of a record of a certificate through the applier, read as text",
    ),
    (
        "crates/config/src/command/tests.rs",
        "the node file of a command of the writer, read as text",
    ),
    (
        "crates/config/src/command/witness/lists/tests.rs",
        "the node file of a command of the lists, read as text",
    ),
    (
        "crates/config/src/command/witness/tests/writers.rs",
        "the node file of a command of the witness, read as text",
    ),
    (
        "crates/settings/src/cross_file/tests.rs",
        "the node files of the checks across files, read as text; the crate opens no socket",
    ),
    (
        "crates/settings/src/node/tests.rs",
        "the node files of the parser tests, read as text; the crate opens no socket",
    ),
    (
        "crates/settings/src/rules/tests.rs",
        "the lines that a setting needs beside it, read as text; the crate opens no socket",
    ),
    (
        "tadoru/tests/bench.rs",
        "the node files that `run.sh --assemble-only` writes, read as text; the test starts no server",
    ),
    (
        "tadoru/src/cli/tests/dig.rs",
        "the node file that the client of `dig` reads to find its server; the server is a socket of port 0",
    ),
    (
        "tadoru/src/cli/tests/proxy_routes.rs",
        "the node file of a check of the proxy routes, read as text",
    ),
    (
        "tadoru/src/tests.rs",
        "the node and server files of the checks of a start, read as text; no server serves them",
    ),
];

/// The repository root, one folder above the crate `tadoru`.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate tadoru has a parent folder")
        .to_path_buf()
}

/// The Rust files of the repository, as paths from its root: the tracked files and the new files
/// that no ignore rule leaves out.
fn sources(root: &Path) -> Vec<PathBuf> {
    let listed = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.rs",
        ])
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

/// The digits at the start of `text`, when they name a port other than 0.
fn nonzero_port(text: &str) -> bool {
    let digits = text.chars().take_while(char::is_ascii_digit).count();
    digits > 0 && text[..digits].bytes().any(|digit| digit != b'0')
}

/// Whether `text` holds a host, a colon and a port other than 0, as in `127.0.0.1:5300`.
fn has_fixed_address(text: &str) -> bool {
    HOSTS.iter().any(|host| {
        text.match_indices(host).any(|(at, _)| {
            text[at + host.len()..]
                .strip_prefix(':')
                .is_some_and(nonzero_port)
        })
    })
}

/// The starts of a tuple of a host and a port.
const HEADS: [&str; 12] = [
    "[127, 0, 0, 1], ",
    "[0, 0, 0, 0], ",
    "\"127.0.0.1\", ",
    "\"0.0.0.0\", ",
    "\"::1\", ",
    "\"localhost\", ",
    "Ipv4Addr::LOCALHOST, ",
    "Ipv6Addr::LOCALHOST, ",
    "Ipv4Addr::UNSPECIFIED, ",
    "Ipv6Addr::UNSPECIFIED, ",
    "LOCALHOST.into(), ",
    "UNSPECIFIED.into(), ",
];

/// Whether `text` holds a host and a port other than 0 as a tuple, as in `([127, 0, 0, 1], 5300)`.
fn has_fixed_tuple(text: &str) -> bool {
    HEADS.iter().any(|head| {
        text.match_indices(head)
            .any(|(at, _)| nonzero_port(&text[at + head.len()..]))
    })
}

/// Whether `statement` binds a fixed port.
fn binds_a_fixed_port(statement: &str) -> bool {
    let binding = statement.contains("bind(")
        || statement.contains("Listener")
        || statement.contains("UdpSocket");
    binding && (has_fixed_address(statement) || has_fixed_tuple(statement))
}

/// Whether `line` is a `listen` setting with a fixed port, such as `tls_listen = ["127.0.0.1:853"]`.
fn names_a_fixed_listen(line: &str) -> bool {
    let setting = ["listen = ", "listen\\\": ", "listen\": "]
        .iter()
        .any(|head| line.contains(head));
    setting && has_fixed_address(line)
}

/// Whether the file `path` is a test file, whose settings are read: a test, or a module of the
/// fixtures that tests share (`testing.rs` and the files under `testing/`).
fn is_test_file(path: &str) -> bool {
    path.starts_with("tadoru/tests/")
        || path.contains("/tests/")
        || path.ends_with("/tests.rs")
        || path.ends_with("_tests.rs")
        || path.ends_with("/testing.rs")
        || path.contains("/testing/")
}

/// Whether `line` ends a statement: with `;`, or with an opening or a closing brace.
fn ends_a_statement(line: &str) -> bool {
    let end = line.trim_end();
    end.ends_with(';') || end.ends_with('{') || end.ends_with('}')
}

/// Whether the entry `needle` of the allow list names the address in `text` with its whole port.
fn allows(needle: &str, text: &str) -> bool {
    text.match_indices(needle).any(|(at, _)| {
        !text[at + needle.len()..]
            .chars()
            .next()
            .is_some_and(|next| next.is_ascii_digit())
    })
}

/// The faults of `text` of the file `path`, as `path:line: text`.
fn faults(path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut statement = String::new();
    let mut first = 0;
    let mut report = |at: usize, text: &str| {
        let allowed = ALLOWED
            .iter()
            .any(|(file, needle, _)| *file == path && allows(needle, text));
        if !allowed {
            found.push(format!("{path}:{}: {}", at + 1, text.trim()));
        }
    };
    for (number, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        if is_test_file(path)
            && !PARSED.iter().any(|(file, _)| *file == path)
            && names_a_fixed_listen(line)
        {
            report(number, line);
        }
        if statement.is_empty() {
            first = number;
        }
        statement.push_str(line.trim());
        statement.push(' ');
        if ends_a_statement(line) {
            if binds_a_fixed_port(&statement) {
                report(first, &statement);
            }
            statement.clear();
        }
    }
    if binds_a_fixed_port(&statement) {
        report(first, &statement);
    }
    found
}

/// No file binds a fixed port.
#[test]
fn no_test_binds_a_fixed_port() {
    let root = root();
    let paths = sources(&root);
    assert!(
        paths.contains(&PathBuf::from("crates/front/src/listeners.rs")),
        "the list of Rust files lacks crates/front/src/listeners.rs, so the scan would pass over \
         nothing"
    );
    let mut found = Vec::new();
    for path in paths {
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
        "let held = UdpSocket::bind(([0, 0, 0, 0], 5353)).unwrap();",
        "let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 5353)).unwrap();",
        "let held = UdpSocket::bind((Ipv6Addr::LOCALHOST, 5353)).unwrap();",
        "let held = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 5353)).unwrap();",
        "let held = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 5353)).unwrap();",
        "let held = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5353)).unwrap();",
        r#"let held = TcpListener::bind("0.0.0.0:853").unwrap();"#,
        r#"let held = TcpListener::bind("localhost:3000").unwrap();"#,
        // A call that rustfmt split over lines.
        "let held = UdpSocket::bind(\n    \"127.0.0.1:5300\",\n)\n.unwrap();",
        "let held = TcpListener::bind(\n    (\n        Ipv4Addr::LOCALHOST,\n        5300,\n    ),\n);",
    ] {
        assert_eq!(faults("crates/x/src/lib.rs", fault).len(), 1, "{fault}");
    }
    for setting in [
        r#"        "listen = [\"127.0.0.1:5301\"]\n","#,
        r#"        "tls_listen = [\"[::1]:853\"]\n","#,
    ] {
        for path in [
            "tadoru/tests/start.rs",
            "crates/front/src/listeners/tests/doors.rs",
            "crates/front/src/listeners/testing.rs",
            "crates/settings/tests/regressions.rs",
            "crates/api/src/tests.rs",
        ] {
            assert_eq!(faults(path, setting).len(), 1, "{path}: {setting}");
        }
        // The text of a file that is no test file is a parser sample, or a default.
        assert!(faults("crates/settings/src/defaults.rs", setting).is_empty());
    }
    for clean in [
        r#"let socket = UdpSocket::bind("127.0.0.1:0").unwrap();"#,
        "let held = UdpSocket::bind(([127, 0, 0, 1], 0)).unwrap();",
        "let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();",
        r#"let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();"#,
        r#"let held = TcpListener::bind("[::]:0").unwrap();"#,
        r#"let target = "127.0.0.1:53".parse().unwrap();"#,
        r#"    // A server on 127.0.0.1:53 with UdpSocket::bind("127.0.0.1:53")"#,
        "let held = UdpSocket::bind(address).unwrap();",
        r#"        "listen = [\"127.0.0.1:0\"]\n","#,
    ] {
        assert!(faults("tadoru/tests/start.rs", clean).is_empty(), "{clean}");
    }
}

/// An entry of the allow list allows its own port in its own file, and no other port or file.
#[test]
fn the_allow_list_names_one_file_and_one_port() {
    let named = "crates/resolver/src/client/proxied/named.rs";
    let line = r#"let udp = tokio::net::UdpSocket::bind("127.0.0.1:53").await.unwrap();"#;
    assert!(faults(named, line).is_empty());
    assert_eq!(faults("crates/server/src/udp.rs", line).len(), 1);
    let other = r#"let udp = UdpSocket::bind("127.0.0.1:5300").unwrap();"#;
    assert_eq!(faults(named, other).len(), 1);
    let pebble = "crates/acme/tests/pebble.rs";
    assert!(faults(pebble, r#"let a = TcpListener::bind("127.0.0.1:5002");"#).is_empty());
    assert_eq!(
        faults(pebble, r#"let a = TcpListener::bind("127.0.0.1:5003");"#).len(),
        1
    );
    for file in ALLOWED
        .iter()
        .map(|(file, _, _)| file)
        .chain(PARSED.iter().map(|(file, _)| file))
    {
        assert!(root().join(file).is_file(), "{file} is listed and gone");
    }
    // A parsed file is read for settings no more, but its binds stay in the scan.
    let setting = r#"        "listen = [\"127.0.0.1:5301\"]\n","#;
    assert!(faults("tadoru/src/cli/tests/dig.rs", setting).is_empty());
    assert_eq!(faults("tadoru/src/cli/tests/dig.rs", other).len(), 1);
}
