//! What this crate depends on. The files under `src/ask/` alone open a connection, so a reader of what
//! a provider sent cannot. One file alone calls the crypto library, and none opens a file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

#[test]
fn the_crate_names_these_crates_alone() {
    let manifest: toml::Table = include_str!("../Cargo.toml").parse().unwrap();
    let mut named: Vec<_> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    named.sort();
    let known = [
        "base64",
        "http-body-util",
        "hyper",
        "hyper-util",
        "outbound",
        "ring",
        "serde",
        "serde_json",
        "tadoru-core",
        "thiserror",
        "tokio",
        "tokio-rustls",
        "tracing",
        "zeroize",
    ];
    assert_eq!(named, known);
    assert!(manifest.get("target").is_none() && manifest.get("build-dependencies").is_none());
}

/// The words of `text`, a source with its comments, that open a connection, run a task or open a
/// file. A module of `ask` counts too: its functions do so for others.
fn io_in(text: &str) -> Vec<&'static str> {
    let code: String = text
        .lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    let words: Vec<&str> = code
        .split(|letter: char| !letter.is_alphanumeric() && letter != '_')
        .filter(|word| !word.is_empty())
        .collect();
    [
        "outbound",
        "tokio",
        "tokio_rustls",
        "rustls",
        "hyper",
        "hyper_util",
        "http_body_util",
        "tracing",
        "ask",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "UnixStream",
        "ToSocketAddrs",
        "to_socket_addrs",
        "fs",
        "File",
        "process",
        "thread",
        "env",
    ]
    .into_iter()
    .filter(|io| words.contains(io))
    .collect()
}

/// `lib.rs` names the module and its exports, and nothing else of it. Break: a call of the client from
/// a reader.
#[test]
fn only_the_requests_do_io() {
    let mut found = Vec::new();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&source, &mut found);
    let (requests, readers): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|path| path.starts_with(source.join("ask")));
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert!(readers.len() > 10, "{readers:?}");
    for path in readers {
        let io = io_in(&std::fs::read_to_string(&path).unwrap());
        let known: &[&str] = match path.ends_with("src/lib.rs") {
            true => &["ask"],
            false => &[],
        };
        assert_eq!(io, known, "{}", path.display());
    }
}

/// The scan above finds each way around it that a reader could take.
#[test]
fn a_reader_that_does_io_is_found() {
    for (text, io) in [
        ("use outbound as proxy;", "outbound"),
        ("use std::{fmt, net::{IpAddr, TcpStream}};", "TcpStream"),
        ("let at = (host, 443).to_socket_addrs();", "to_socket_addrs"),
        ("crate::ask::anything()", "ask"),
        ("std::fs::read(path)", "fs"),
        ("use tokio\n::net;", "tokio"),
    ] {
        assert_eq!(io_in(text), [io], "{text}");
    }
    assert!(io_in("use std::net::IpAddr; // tokio\nlet task = 1;").is_empty());
}

/// Every source file under `dir`, but those of the tests.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with("src/tests") || path.ends_with("src/tests.rs") {
            continue;
        }
        if path.is_dir() {
            sources(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn one_file_calls_the_crypto_library() {
    let mut found = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(found.len() > 8, "{found:?}");
    // `String::new` ends with the same letters, so the character before the name counts. The module
    // of the TLS library that names its provider is no call.
    let names = |text: &str| {
        text.match_indices("ring::")
            .filter(|(at, _)| !text[..*at].ends_with("rustls::crypto::"))
            .any(|(at, _)| !text[..at].ends_with(|before: char| before.is_alphanumeric()))
    };
    found.retain(|path| names(&std::fs::read_to_string(path).unwrap()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("src/signature.rs"), "{found:?}");
}
