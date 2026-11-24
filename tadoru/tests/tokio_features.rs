//! The `tokio` features of the manifests, and the sockets and files of `pipeline`.
//!
//! A crate that inherits a workspace dependency gets the features of the workspace entry as well
//! as its own, so an entry that names features makes the list of each crate a no-op. The
//! workspace entry therefore names none, and no crate asks for `full`, `fs` or `process`, in a
//! table of dependencies or through a feature of its own (`tokio/fs`, `tokio?/fs`).
//!
//! `pipeline` is the query path. Its own manifest asks tokio for no `net`, `fs` or `process`, and
//! its production source (that is, `src/` outside its test modules) names no tokio `net`, `fs` or
//! `process`, no socket type, no file type and no `std::fs` or `std::process`. The scan reads
//! text: it is a guard against the plain forms, a `use` tree over several lines included, and it
//! does not follow a macro or an alias of a path (an `as` rename of `tokio` is refused for that
//! reason). The build of `pipeline` still has tokio `net` on, because `resolver` and `outbound`,
//! which it depends on, ask for it; this file does not claim otherwise.
//!
//! Last, the shipped build of the workspace turns on tokio `fs`, `process` and `full` nowhere,
//! whichever crate or dependency would ask, with all features on. `cargo metadata` gives the
//! features that the resolver settled on, so this holds for a dependency that enables them too,
//! which a read of the manifests cannot see. It is a test and not a step of CI, so a developer
//! meets it before a push, and the gate runs it with the rest of the tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The root of the workspace, one folder above `tadoru/`.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Each manifest of a member of the workspace: the crates, the binary and `xtask`.
fn manifests() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("Cargo.toml"))
        .filter(|path| path.exists())
        .collect();
    found.push(root().join("tadoru/Cargo.toml"));
    found.push(root().join("xtask/Cargo.toml"));
    found.sort();
    found
}

fn read(path: &Path) -> toml::Table {
    fs::read_to_string(path).unwrap().parse().unwrap()
}

/// The tables of dependencies of a manifest: the plain ones, those of the tests and of the build,
/// each also under every `[target.*]`.
fn tables(manifest: &toml::Table) -> Vec<(&'static str, &toml::Table)> {
    let keys = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut found: Vec<(&'static str, &toml::Table)> = keys
        .iter()
        .filter_map(|key| Some((*key, manifest.get(*key)?.as_table()?)))
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            found.extend(
                keys.iter()
                    .filter_map(|key| Some((*key, target.get(*key)?.as_table()?))),
            );
        }
    }
    found
}

/// The package that an entry names: its `package`, else the key. An entry with `workspace = true`
/// takes the `package` of the entry of the same key in `[workspace.dependencies]`.
fn package<'a>(key: &'a str, value: &'a toml::Value, inherited: &'a toml::Table) -> &'a str {
    let from_workspace = value
        .get("workspace")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    let entry = match from_workspace {
        true => inherited.get(key).unwrap_or(value),
        false => value,
    };
    entry
        .get("package")
        .or_else(|| value.get("package"))
        .and_then(toml::Value::as_str)
        .unwrap_or(key)
}

/// The entries of one manifest that are tokio, as the table that holds them and the features
/// that the entry itself names. A rename, a target table and a table of tests are all found. The
/// features of the crate that pass on to tokio (`tokio/fs`, `tokio?/fs`, also through a rename)
/// are entries of the kind `features`.
fn tokio_entries(
    manifest: &toml::Table,
    workspace: &toml::Table,
) -> Vec<(&'static str, Vec<String>)> {
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let mut found = Vec::new();
    let mut keys = vec!["tokio".to_string()];
    for (kind, table) in tables(manifest) {
        for (key, value) in table {
            if package(key, value, &inherited) != "tokio" {
                continue;
            }
            keys.push(key.clone());
            let features = value
                .get("features")
                .and_then(toml::Value::as_array)
                .map(|names| {
                    names
                        .iter()
                        .map(|name| name.as_str().unwrap().to_string())
                        .collect()
                })
                .unwrap_or_default();
            found.push((kind, features));
        }
    }
    let mut passed = Vec::new();
    if let Some(features) = manifest.get("features").and_then(toml::Value::as_table) {
        for value in features.values().filter_map(toml::Value::as_array) {
            for item in value.iter().filter_map(toml::Value::as_str) {
                let Some((left, right)) = item.split_once('/') else {
                    continue;
                };
                if keys.iter().any(|key| key == left.trim_end_matches('?')) {
                    passed.push(right.to_string());
                }
            }
        }
    }
    if !passed.is_empty() {
        found.push(("features", passed));
    }
    found
}

fn workspace_manifest() -> toml::Table {
    read(&root().join("Cargo.toml"))
}

#[test]
fn the_workspace_entry_names_no_feature() {
    let manifest = workspace_manifest();
    let tokio = &manifest["workspace"]["dependencies"]["tokio"];
    assert!(
        tokio.is_str() || tokio.get("features").is_none(),
        "the workspace entry of tokio names features: {tokio}"
    );
    assert!(
        tokio.get("default-features").is_none(),
        "the workspace entry of tokio sets default-features: {tokio}"
    );
}

#[test]
fn no_manifest_asks_for_the_full_set_a_file_or_a_process() {
    let workspace = workspace_manifest();
    for path in manifests() {
        for (kind, features) in tokio_entries(&read(&path), &workspace) {
            for name in features {
                assert!(
                    !["full", "fs", "process"].contains(&name.as_str()),
                    "{} asks tokio for {name} in [{kind}]",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn the_pipeline_manifest_asks_tokio_for_no_socket_file_or_process() {
    let workspace = workspace_manifest();
    let manifest = read(&root().join("crates/pipeline/Cargo.toml"));
    let entries = tokio_entries(&manifest, &workspace);
    assert!(
        entries.iter().any(|(kind, _)| *kind == "dependencies"),
        "the pipeline names tokio"
    );
    for (kind, features) in entries {
        if kind == "dev-dependencies" {
            // The tests of the pipeline bind a socket on loopback, so `net` is asked for there.
            continue;
        }
        for name in features {
            assert!(
                !["net", "fs", "process"].contains(&name.as_str()),
                "the pipeline asks tokio for {name} in [{kind}]"
            );
        }
    }
}

/// The types of a socket or a file that production code of the pipeline must not name.
const OPENERS: [&str; 9] = [
    "UdpSocket",
    "TcpSocket",
    "TcpStream",
    "TcpListener",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "OpenOptions",
    "File",
];

/// The words of a piece of source, split on what is not part of a name.
fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// The text of `line` without its comment: the part before a `//` that is not inside a string.
fn code_of(line: &str) -> &str {
    let bytes = line.as_bytes();
    let (mut quoted, mut at) = (false, 0);
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if quoted => at += 1,
            b'"' => quoted = !quoted,
            b'/' if !quoted && bytes.get(at + 1) == Some(&b'/') => return &line[..at],
            _ => {}
        }
        at += 1;
    }
    line
}

/// The places in `text`, a production source with the test module cut off, that open a socket, a
/// file or a process. A `use` statement is joined up to its `;` first, so a list over many lines
/// or a nested one is read as one: any of `net`, `fs` and `process` in a `use` of `tokio` is
/// refused, so is `use tokio as ..`, and `fs` or `process` in a `use` of `std`. Outside a `use`,
/// a path into `tokio::{net, fs, process}`, `std::fs`, `std::process` and `std::os::unix::net`,
/// and a word of `OPENERS`, are refused. Comments do not count.
fn openers(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut statement = String::new();
    let mut from = 0;
    for (at, line) in text.lines().enumerate() {
        let code = code_of(line);
        if statement.is_empty() {
            let head = code.trim_start();
            let head = head
                .strip_prefix("pub ")
                .or_else(|| head.strip_prefix("pub(crate) "))
                .or_else(|| head.strip_prefix("pub(super) "))
                .unwrap_or(head);
            if head.starts_with("use ") {
                from = at + 1;
                statement = code.to_string();
            }
        } else {
            statement.push(' ');
            statement.push_str(code);
        }
        let text = if statement.is_empty() {
            code
        } else {
            statement.as_str()
        };
        let in_use = !statement.is_empty();
        if in_use && !code.contains(';') {
            continue;
        }
        let mut hit_at = |what: &str| {
            let line = if in_use { from } else { at + 1 };
            found.push(format!("line {line}: {what}"));
        };
        let all = words(text);
        if in_use {
            let body = text.trim_start().trim_start_matches("pub").trim_start();
            let body = body
                .trim_start_matches("(crate)")
                .trim_start_matches("(super)")
                .trim_start()
                .trim_start_matches("use")
                .trim_start()
                .trim_start_matches("::");
            let root = words(body).first().copied().unwrap_or("");
            if root == "tokio" {
                for word in &all[1..] {
                    if ["net", "fs", "process"].contains(word) {
                        hit_at(&format!("use tokio .. {word}"));
                    }
                }
                let path = words(body);
                for pair in path.windows(2) {
                    if pair[1] == "as" && (pair[0] == "tokio" || pair[0] == "self") {
                        hit_at("use tokio as");
                    }
                }
            }
            if root == "std" || root == "core" {
                for word in &all[1..] {
                    if ["fs", "process"].contains(word) {
                        hit_at(&format!("use std .. {word}"));
                    }
                }
            }
        } else {
            for module in ["net", "fs", "process"] {
                if text.contains(&format!("tokio::{module}")) {
                    hit_at(&format!("tokio::{module}"));
                }
            }
            if let Some(rest) = text.split("tokio::{").nth(1) {
                let list = rest.split('}').next().unwrap_or("");
                for word in words(list) {
                    if ["net", "fs", "process"].contains(&word) {
                        hit_at(&format!("tokio::{{{word}}}"));
                    }
                }
            }
            if all.windows(3).any(|w| w == ["extern", "crate", "tokio"]) {
                hit_at("extern crate tokio");
            }
            for path in ["std::fs", "std::process", "std::os::unix::net"] {
                if text.contains(path) {
                    hit_at(path);
                }
            }
        }
        for opener in OPENERS {
            if all.contains(&opener) {
                hit_at(opener);
            }
        }
        if in_use {
            statement.clear();
        }
    }
    found
}

/// The name of a module in a line `mod NAME;` or `mod NAME {`, with its visibility cut off.
fn module_of(line: &str) -> Option<(&str, bool)> {
    let mut line = line.trim();
    if let Some(rest) = line.strip_prefix("pub") {
        line = match rest.strip_prefix('(') {
            Some(inner) => inner.split_once(") ").map_or(line, |(_, after)| after),
            None => rest.trim_start(),
        };
    }
    let rest = line.strip_prefix("mod ")?;
    let name_end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    let (name, tail) = rest.split_at(name_end);
    match tail.trim() {
        ";" => Some((name, false)),
        "{" => Some((name, true)),
        _ => None,
    }
}

/// `text` without its test module: a line `#[cfg(test)]`, then attributes, then `mod tests;`
/// (those lines go) or `mod tests {` (all the lines of the module go, to the line `}` of the same
/// indentation, which rustfmt gives it). The rest of the file stays, whatever follows. A module of
/// another name, `tests_support` as one, stays.
fn production(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        if lines[at].trim() == "#[cfg(test)]" {
            let mut next = at + 1;
            while next < lines.len() && lines[next].trim().starts_with("#[") {
                next += 1;
            }
            if let Some((name, inline)) = lines.get(next).and_then(|line| module_of(line))
                && name == "tests"
            {
                if !inline {
                    at = next + 1;
                    continue;
                }
                let indent = lines[next].len() - lines[next].trim_start().len();
                let close = format!("{}}}", " ".repeat(indent));
                let end = (next + 1..lines.len())
                    .find(|end| {
                        let line = lines[*end];
                        !line.trim().is_empty() && line.len() - line.trim_start().len() <= indent
                    })
                    .expect("the test module is closed");
                assert_eq!(
                    lines[end], close,
                    "the test module does not end with a line that holds `}}` alone"
                );
                at = end + 1;
                continue;
            }
        }
        kept.push(lines[at]);
        at += 1;
    }
    kept.join("\n")
}

/// Each `.rs` file below `dir`, sorted.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// The production files of the pipeline: all of `src/` but the test files, which are `tests.rs`,
/// each file below a folder named `tests`, and `src/capture.rs`, which `lib.rs` compiles for tests
/// alone.
fn pipeline_production_files() -> Vec<PathBuf> {
    let src = root().join("crates/pipeline/src");
    sources(&src)
        .into_iter()
        .filter(|path| {
            let relative = path.strip_prefix(&src).unwrap();
            let in_tests = relative
                .components()
                .any(|part| part.as_os_str() == "tests");
            let name = path.file_name().unwrap();
            !in_tests && name != "tests.rs" && relative != Path::new("capture.rs")
        })
        .collect()
}

#[test]
fn the_pipeline_production_source_opens_no_socket_file_or_process() {
    let files = pipeline_production_files();
    assert!(
        files.len() > 10,
        "the scan found only {} files",
        files.len()
    );
    for path in files {
        let text = production(&fs::read_to_string(&path).unwrap());
        let found = openers(&text);
        assert!(
            found.is_empty(),
            "{} opens a socket, a file or a process: {found:?}",
            path.display()
        );
    }
}

#[test]
fn capture_is_compiled_for_tests_alone() {
    // The scan above skips `capture.rs`; this keeps the skip true.
    let lib = fs::read_to_string(root().join("crates/pipeline/src/lib.rs")).unwrap();
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|line| *line == "mod capture;")
        .expect("lib.rs names the module capture");
    assert!(
        lines[..at]
            .iter()
            .rev()
            .take_while(|line| line.starts_with("#["))
            .any(|line| *line == "#[cfg(test)]"),
        "capture.rs is compiled outside tests, so the scan must read it"
    );
}

#[test]
fn the_openers_are_found_in_each_form() {
    for hidden in [
        "let a = tokio::net::UdpSocket::bind(x);",
        "use tokio::net;",
        "use tokio::{net, time};",
        "use tokio::{sync, fs};",
        "use tokio::{process::Command};",
        "let c = tokio::process::Command::new(x);",
        "let f = tokio::fs::read(p);",
        "let s = std::net::TcpStream::connect(a);",
        "use std::net::{IpAddr, TcpListener};",
        "let l = std::os::unix::net::UnixListener::bind(p);",
        "use std::os::unix::net::UnixDatagram;",
        "let s = tokio::net::TcpSocket::new_v4();",
        "use std::{fs, io};",
        "use std::fs::File;",
        "let f = std::fs::read(p);",
        "let f = File::open(p);",
        "let o = OpenOptions::new();",
        "let c = std::process::Command::new(x);",
        "use std::process;",
        "use tokio as t;",
        "use tokio::{self as rt};",
        "use tokio::{self as rt, sync};",
        "extern crate tokio as rt;",
        "use tokio::{\n    sync::mpsc,\n    net::UdpSocket,\n};",
        "use tokio::{\n    sync::mpsc,\n    time,\n    fs,\n};",
        "use tokio::{sync::{mpsc, oneshot}, io::{self, AsyncReadExt}, process::Command};",
        "use tokio::{time, task::{self, JoinSet}, fs::File};",
        "pub use tokio::net::TcpListener;",
        "pub(crate) use tokio::{net};",
    ] {
        assert!(!openers(hidden).is_empty(), "{hidden}");
    }
    for fine in [
        "use std::net::{IpAddr, SocketAddr};",
        "use tokio::{sync, time};",
        "use tokio::sync::mpsc;",
        "let t = tokio::time::timeout(d, f);",
        "// tokio::net::UdpSocket is in a test",
        "let netted = 1; let fs_len = 2;",
        "let address = \"https://example.test/fs\"; let tokio_net = 1;",
        "use tokio::{\n    sync::mpsc,\n    time,\n};",
        "use std::{io, sync::Arc};",
        "let t = tokio_util::time::DelayQueue::new();",
    ] {
        assert!(openers(fine).is_empty(), "{fine}");
    }
    assert!(!openers("let a = \"https://x\"; let s = std::fs::read(p);").is_empty());
    let split = "fn a() {}\n#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod tests {\n    use tokio::net::UdpSocket;\n}\n";
    assert!(openers(&production(split)).is_empty());
    let kept =
        "#[cfg(test)]\nmod helper;\nuse tokio::net::UdpSocket;\n#[cfg(test)]\nmod tests {}\n";
    assert!(!openers(&production(kept)).is_empty());
    // The shape of `transfer.rs`: the declaration of the test module comes first, and the
    // production code follows it. Only the declaration goes.
    let declared =
        "#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod tests;\nuse tokio::net::UdpSocket;\n";
    assert!(!openers(&production(declared)).is_empty());
    // A module whose name only starts with `tests` is production code.
    let support = "#[cfg(test)]\nmod tests_support;\nuse tokio::net::UdpSocket;\n";
    assert!(!openers(&production(support)).is_empty());
    // A comment after the closing line, or a close that is not alone: the scan finds the opener
    // that follows, or stops. It never drops production code.
    let trailing = "#[cfg(test)]\nmod tests {\n    fn a() {}\n} // tests\nuse tokio::net::UdpSocket;\nfn b() {\n}\n";
    let outcome = std::panic::catch_unwind(|| openers(&production(trailing)));
    assert!(outcome.map_or(true, |found| !found.is_empty()));
    let scoped =
        "#[cfg(test)]\npub(super) mod tests {\n    fn a() {}\n}\nuse tokio::net::UdpSocket;\n";
    assert!(!openers(&production(scoped)).is_empty());
    let inline = "#[cfg(test)]\nmod tests {\n    fn a() {}\n}\nuse tokio::net::UdpSocket;\n";
    assert!(!openers(&production(inline)).is_empty());
}

#[test]
fn the_scan_reads_the_production_code_of_transfer() {
    let text = fs::read_to_string(root().join("crates/pipeline/src/transfer.rs")).unwrap();
    assert!(
        production(&text).contains("fn asks_transfer"),
        "the scan cuts transfer.rs before its production code"
    );
}

#[test]
fn a_hidden_tokio_entry_is_found() {
    let workspace: toml::Table = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                                  tokio = \"1\"\n\
                                  rt = { package = \"tokio\", version = \"1\" }\n"
        .parse()
        .unwrap();
    let names = |manifest: &str| {
        let manifest: toml::Table = manifest.parse().unwrap();
        tokio_entries(&manifest, &workspace)
    };
    for hidden in [
        "[dependencies]\ntokio.workspace = true\n",
        "[dependencies.tokio]\nworkspace = true\n",
        "[dependencies]\ntok = { package = \"tokio\", version = \"1\", features = [\"fs\"] }\n",
        "[target.'cfg(unix)'.dependencies]\ntokio = { workspace = true, features = [\"fs\"] }\n",
        "[target.'cfg(unix)'.dev-dependencies]\ntok = { package = \"tokio\", version = \"1\" }\n",
        "[build-dependencies]\ntokio = { workspace = true, features = [\"process\"] }\n",
        "[dependencies]\nrt.workspace = true\n",
    ] {
        assert_eq!(names(hidden).len(), 1, "{hidden}");
    }
    for hidden in [
        "[features]\ntest-support = [\"tokio/fs\"]\n",
        "[features]\ntest-support = [\"tokio?/process\"]\n",
        "[features]\nwide = [\"tokio/full\"]\n",
        "[dependencies]\ntok = { package = \"tokio\", version = \"1\", optional = true }\n[features]\nwide = [\"tok/fs\"]\n",
    ] {
        let found = names(hidden);
        assert!(
            found.iter().any(|(kind, features)| *kind == "features"
                && features
                    .iter()
                    .any(|name| ["fs", "process", "full"].contains(&name.as_str()))),
            "{hidden}"
        );
    }
    assert!(names("[features]\ntest-support = [\"dep:x\", \"other/fs\"]\n").is_empty());
    assert!(names("[dependencies]\ntokio-rustls.workspace = true\n").is_empty());
    let renamed = names(
        "[dependencies]\ntok = { package = \"tokio\", version = \"1\", features = [\"fs\"] }\n",
    );
    assert_eq!(renamed[0].1, ["fs"]);
}

#[test]
fn the_build_of_the_workspace_turns_on_neither_fs_nor_process() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
            "--filter-platform",
            "x86_64-unknown-linux-gnu",
        ])
        .current_dir(root())
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let nodes = metadata["resolve"]["nodes"].as_array().unwrap();
    let tokio: Vec<&serde_json::Value> = nodes
        .iter()
        .filter(|node| node["id"].as_str().unwrap().contains("#tokio@"))
        .collect();
    assert_eq!(tokio.len(), 1, "one tokio in the build of the workspace");
    let features: Vec<&str> = tokio[0]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert!(
        !features.is_empty(),
        "the features of tokio are read: {features:?}"
    );
    for name in ["fs", "process", "full"] {
        assert!(
            !features.contains(&name),
            "the build of the workspace turns on tokio {name}: {features:?}"
        );
    }
}
