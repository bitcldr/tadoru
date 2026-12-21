//! `settings` holds what the configuration files say and the snapshot, and writes nothing.
//!
//! - It reaches no store: no `config`, `state`, `zone-store`, `query-log` or `sqlite-base` of the
//!   workspace, and no `notify` or `rusqlite`, by its own manifest or through any crate that it
//!   names. The test follows the graph that `cargo metadata` resolves, through the crates of the
//!   workspace and the crates from outside it, for every platform. It also reads each manifest of
//!   the workspace in each table and under each `[target.*]`, and resolves a rename by
//!   `package =`, a path and an entry of `[workspace.dependencies]`, so the rule holds before a
//!   lock names the edge.
//! - Its production code writes no file and walks no directory. It reads one whole file at a time,
//!   and looks at each step of a path with no link followed. The scan reads each production file
//!   of `src` with its comments and the text of its strings blanked, drops each item under a `cfg`
//!   that needs `test`, and expands each `use` with its groups, globs and renames. It refuses each
//!   path of `std`, `tokio::fs`, `file_io::atomic`, `rustix::fs` and `rustix::io` that writes,
//!   changes or walks, with or without a leading `::`, and each method call of a path or a file
//!   that does.
//! - Each event and each span of its production code names the target `config::` and the path of
//!   its module, as the path was in `config`, so a filter `config` of an operator covers it. The
//!   scan reads the crate `tracing` and its macros under the names that a `use` gives them, and the
//!   target of an `#[instrument]` in its arguments.
//!
//! The scan reads lines, not the scopes of Rust: the renames of every `use` of a file count in
//! the whole file, so a rename in one module can hide or change a path of the same name in
//! another module of that file. The files of `src` have no such pair.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The manifest of this crate.
const MANIFEST: &str = include_str!("../Cargo.toml");

/// The crates that hold a store, or watch the disk, which `settings` never reaches.
const STORES: [&str; 7] = [
    "config",
    "state",
    "zone-store",
    "query-log",
    "sqlite-base",
    "notify",
    "rusqlite",
];

/// Every table of dependencies, for the manifest of this crate, whose tests build with it too.
const ALL: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// The tables that a build of a crate that the manifest names takes.
const BUILT: [&str; 2] = ["dependencies", "build-dependencies"];

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The directory of this crate, from which a path of its manifest is read.
fn here() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The package name of the manifest in `directory`, where there is one.
fn package_in(directory: &Path) -> Option<String> {
    let text = std::fs::read_to_string(directory.join("Cargo.toml")).ok()?;
    let table: toml::Table = text.parse().ok()?;
    Some(table.get("package")?.get("name")?.as_str()?.to_owned())
}

/// The package that a dependency names: its `package` key, else the package of the manifest that
/// its `path` reaches from `base` where that is a file, else the last segment of the path, else the
/// key.
fn package_of(key: &str, entry: &toml::Value, base: &Path) -> String {
    if let Some(package) = entry.get("package").and_then(toml::Value::as_str) {
        return package.to_owned();
    }
    let Some(path) = entry.get("path").and_then(toml::Value::as_str) else {
        return key.to_owned();
    };
    package_in(&base.join(path)).unwrap_or_else(|| {
        let last = path.trim_end_matches('/').rsplit('/').next();
        last.unwrap_or(key).to_owned()
    })
}

/// The package of each dependency of `manifest` in the tables `kinds`, at the top and under each
/// `[target.*]`. A dependency with `workspace = true` takes its `package` and its `path` from the
/// entry of the same key in `[workspace.dependencies]` of `workspace`, whose paths are read from
/// the root. A path of the manifest itself is read from `base`.
fn edges(manifest: &str, base: &Path, kinds: &[&str], workspace: &str) -> BTreeSet<String> {
    let workspace: toml::Table = workspace.parse().expect("the manifest of the workspace");
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let manifest: toml::Table = manifest.parse().expect("a manifest");
    let mut scopes = vec![&manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values().filter_map(toml::Value::as_table));
    }
    let mut found = BTreeSet::new();
    for scope in scopes {
        for kind in kinds {
            let Some(table) = scope.get(*kind).and_then(toml::Value::as_table) else {
                continue;
            };
            for (key, value) in table {
                let from_workspace = value
                    .get("workspace")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                let package = match (from_workspace, inherited.get(key)) {
                    (true, Some(entry)) => package_of(key, entry, &root()),
                    _ => package_of(key, value, base),
                };
                found.insert(package);
            }
        }
    }
    found
}

/// The packages of the workspace, each with its directory: each crate of `crates/`, the binary and
/// `xtask`.
fn members() -> BTreeMap<String, PathBuf> {
    let mut directories: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    directories.push(root().join("tadoru"));
    directories.push(root().join("xtask"));
    directories
        .into_iter()
        .filter_map(|path| Some((package_in(&path)?, path)))
        .collect()
}

/// Every package that `manifest` in `base` names, in any table, with its inherited entries read
/// from `workspace`, and every package that a build of a crate of the workspace among them names,
/// to the end. A package from outside the workspace is in the set too, but its own edges are not
/// read.
fn reached(manifest: &str, base: &Path, workspace: &str) -> BTreeSet<String> {
    let members = members();
    let mut found = BTreeSet::new();
    let mut next: Vec<String> = edges(manifest, base, &ALL, workspace).into_iter().collect();
    while let Some(package) = next.pop() {
        if !found.insert(package.clone()) {
            continue;
        }
        let Some(directory) = members.get(&package) else {
            continue;
        };
        let text = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        next.extend(edges(&text, directory, &BUILT, WORKSPACE));
    }
    found
}

/// The stores that `manifest`, with its inherited entries read from `workspace`, reaches.
fn stores_reached(manifest: &str, workspace: &str) -> Vec<&'static str> {
    let reached = reached(manifest, &here(), workspace);
    STORES
        .into_iter()
        .filter(|store| reached.contains(*store))
        .collect()
}

/// E4 by the manifests: `settings` reaches no store. Break: `state.workspace = true` in
/// `[dependencies]` of this crate.
#[test]
fn settings_reaches_no_store_crate() {
    let members = members();
    for crate_name in [
        "config",
        "settings",
        "state",
        "zone-store",
        "zone",
        "tadoru",
    ] {
        assert!(
            members.contains_key(crate_name),
            "the scan found the crates of the workspace: {members:?}"
        );
    }
    let reached = reached(MANIFEST, &here(), WORKSPACE);
    for crate_name in [
        "zone",
        "blocklist",
        "file-io",
        "tadoru-core",
        "dns-proto",
        "toml",
    ] {
        assert!(
            reached.contains(crate_name),
            "the scan followed the edges of settings: {reached:?}"
        );
    }
    assert_eq!(
        stores_reached(MANIFEST, WORKSPACE),
        Vec::<&str>::new(),
        "settings reaches a store: {reached:?}"
    );
}

/// The packages that the package `root` of the workspace reaches in `metadata`, the output of
/// `cargo metadata`: each package of an edge of any kind from `root`, whose tests build with it,
/// and of a normal or a build edge from there on, to the end. A crate from outside the workspace
/// is followed like a crate of the workspace.
fn resolved_reach(metadata: &serde_json::Value, root: &str) -> BTreeSet<String> {
    let packages = metadata["packages"].as_array().expect("the packages");
    let names: BTreeMap<&str, &str> = packages
        .iter()
        .map(|package| {
            let id = package["id"].as_str().expect("an id");
            (id, package["name"].as_str().expect("a name"))
        })
        .collect();
    let start = packages
        .iter()
        .find(|package| package["name"] == root && package["source"].is_null())
        .and_then(|package| package["id"].as_str())
        .expect("the root package in the workspace");
    let nodes: BTreeMap<&str, &serde_json::Value> = metadata["resolve"]["nodes"]
        .as_array()
        .expect("the resolved graph")
        .iter()
        .map(|node| (node["id"].as_str().expect("an id of a node"), node))
        .collect();
    let mut seen = BTreeSet::new();
    let mut next = vec![(start, true)];
    while let Some((id, is_root)) = next.pop() {
        if !seen.insert(id) {
            continue;
        }
        let deps = nodes[id]["deps"].as_array().expect("the edges of a node");
        for dep in deps {
            let built = dep["dep_kinds"]
                .as_array()
                .expect("the kinds of an edge")
                .iter()
                .any(|kind| kind["kind"].is_null() || kind["kind"] == "build");
            if is_root || built {
                next.push((dep["pkg"].as_str().expect("the package of an edge"), false));
            }
        }
    }
    seen.remove(start);
    seen.into_iter().map(|id| names[id].to_owned()).collect()
}

/// The stores among `reached`.
fn stores_among(reached: &BTreeSet<String>) -> Vec<&'static str> {
    STORES
        .into_iter()
        .filter(|store| reached.contains(*store))
        .collect()
}

/// E4 by the resolved graph: `settings` reaches no store through any crate, of the workspace or
/// from outside it, on any platform. Break: `state.workspace = true` in `[dependencies]` of this
/// crate.
#[test]
fn settings_reaches_no_store_in_the_resolved_graph() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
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
    let reached = resolved_reach(&metadata, "settings");
    for crate_name in ["zone", "blocklist", "toml", "rustix", "serde", "libc"] {
        assert!(
            reached.contains(crate_name),
            "the walk followed the graph: {reached:?}"
        );
    }
    assert_eq!(
        stores_among(&reached),
        Vec::<&str>::new(),
        "settings reaches a store: {reached:?}"
    );
}

/// A resolved graph of `edges`, each from a package to a package with the kind of the edge, as
/// `cargo metadata` gives it. `settings`, `zone` and `state` are of the workspace, and every other
/// package comes from a registry.
fn graph(edges: &[(&str, &str, Option<&str>)]) -> serde_json::Value {
    let mut names: BTreeSet<&str> = BTreeSet::from(["settings"]);
    for (from, to, _) in edges {
        names.extend([*from, *to]);
    }
    let id = |name: &str| format!("id of {name}");
    let packages: Vec<serde_json::Value> = names
        .iter()
        .map(|name| {
            let source = (!["settings", "zone", "state"].contains(name))
                .then_some("registry+https://github.com/rust-lang/crates.io-index");
            serde_json::json!({ "id": id(name), "name": name, "source": source })
        })
        .collect();
    let nodes: Vec<serde_json::Value> = names
        .iter()
        .map(|name| {
            let deps: Vec<serde_json::Value> = edges
                .iter()
                .filter(|(from, _, _)| from == name)
                .map(|(_, to, kind)| {
                    serde_json::json!({
                        "name": to.replace('-', "_"),
                        "pkg": id(to),
                        "dep_kinds": [{ "kind": kind, "target": null }],
                    })
                })
                .collect();
            serde_json::json!({ "id": id(name), "deps": deps })
        })
        .collect();
    serde_json::json!({ "packages": packages, "resolve": { "nodes": nodes } })
}

/// Each path of the resolved graph to a store fails the rule: through a crate from outside the
/// workspace, by a dev edge of `settings`, by a build edge of a crate it takes, and through a crate
/// of the workspace. A dev edge of a crate that `settings` takes is not built, and passes. Breaks:
/// the edges of a crate from outside the workspace not followed; the dev edges of `settings` left
/// out; a dev edge of a dependency followed.
#[test]
fn each_path_of_the_resolved_graph_to_a_store_fails() {
    let normal = None;
    let reaching = [
        vec![
            ("settings", "helper", normal),
            ("helper", "rusqlite", normal),
        ],
        vec![("settings", "state", Some("dev"))],
        vec![
            ("settings", "helper", normal),
            ("helper", "notify", Some("build")),
        ],
        vec![
            ("settings", "zone", normal),
            ("zone", "helper", normal),
            ("helper", "sqlite-base", normal),
        ],
    ];
    for edges in reaching {
        let reached = resolved_reach(&graph(&edges), "settings");
        assert!(!stores_among(&reached).is_empty(), "{edges:?}");
    }
    let passing = [
        ("settings", "helper", normal),
        ("helper", "rusqlite", Some("dev")),
    ];
    let reached = resolved_reach(&graph(&passing), "settings");
    assert_eq!(stores_among(&reached), Vec::<&str>::new(), "{passing:?}");
    assert_eq!(reached, BTreeSet::from(["helper".to_owned()]));
}

/// Each form of an edge to a store fails the rule: one under `[target.*]`, a rename by
/// `package =` with a path and without one, a path in the dev and the build tables, an inherited
/// entry, and an edge through another crate of the workspace. A dependency that holds no store
/// passes. Breaks: the `[target.*]` tables left out of the scan; `package =` not read; the crates
/// that settings names not followed.
#[test]
fn each_hidden_form_fails() {
    let package = "[package]\nname = \"settings\"\n";
    let forms = [
        "[target.'cfg(unix)'.dependencies]\nstate.workspace = true\n",
        "[dependencies]\nstore = { package = \"state\", path = \"../state\" }\n",
        "[dependencies]\nstore = { package = \"zone-store\", version = \"0.1\" }\n",
        "[dev-dependencies]\nstore = { path = \"../config\" }\n",
        "[build-dependencies]\nstore = { path = \"../sqlite-base\" }\n",
        "[dependencies]\nrusqlite.workspace = true\n",
        "[dependencies]\napi.workspace = true\n",
    ];
    for table in forms {
        let manifest = format!("{package}{table}");
        assert!(
            !stores_reached(&manifest, WORKSPACE).is_empty(),
            "{manifest}"
        );
    }
    let outside = format!("{package}[dependencies]\nrustix.workspace = true\n");
    assert!(stores_reached(&outside, WORKSPACE).is_empty(), "{outside}");
}

/// The text of a Rust source with each comment and the text of each string and char literal
/// blanked to spaces, so each offset of the source is the same offset here. The quotes stay.
fn blank(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    let blank_to = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            let end = bytes[i..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |at| i + at);
            blank_to(&mut out, i, end);
            i = end;
        } else if bytes[i..].starts_with(b"/*") {
            let end = source[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |at| i + 4 + at);
            blank_to(&mut out, i, end);
            i = end;
        } else if bytes[i] == b'r'
            && (bytes.get(i + 1) == Some(&b'"') || bytes.get(i + 1) == Some(&b'#'))
            && !bytes
                .get(i.wrapping_sub(1))
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            let hashes = bytes[i + 1..]
                .iter()
                .take_while(|byte| **byte == b'#')
                .count();
            if bytes.get(i + 1 + hashes) != Some(&b'"') {
                i += 1;
                continue;
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let start = i + 2 + hashes;
            let end = source[start..]
                .find(&close)
                .map_or(bytes.len(), |at| start + at);
            blank_to(&mut out, start, end);
            i = end + close.len();
        } else if bytes[i] == b'"' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            blank_to(&mut out, i + 1, j.min(bytes.len()));
            i = j + 1;
        } else if bytes[i] == b'\''
            && (bytes.get(i + 2) == Some(&b'\'')
                || (bytes.get(i + 1) == Some(&b'\\') && bytes[i + 2..].contains(&b'\'')))
        {
            let end = bytes[i + 1..]
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, byte)| **byte == b'\'')
                .map_or(bytes.len(), |(at, _)| i + 1 + at);
            blank_to(&mut out, i + 1, end);
            i = end + 1;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("the blanked text is UTF-8")
}

/// Whether the predicate of a `cfg` needs `test`: `test` itself, or `all(..)` with `test` among
/// its parts.
fn needs_test(predicate: &str) -> bool {
    let predicate = predicate.trim();
    if predicate == "test" {
        return true;
    }
    predicate
        .strip_prefix("all(")
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|parts| split_top(parts).iter().any(|part| needs_test(part)))
}

/// The parts of a list split at its commas of depth zero.
fn split_top(list: &str) -> Vec<String> {
    let (mut parts, mut depth, mut part) = (Vec::new(), 0usize, String::new());
    for character in list.chars() {
        match character {
            '(' | '{' => depth += 1,
            ')' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut part));
                continue;
            }
            _ => {}
        }
        part.push(character);
    }
    if !part.trim().is_empty() {
        parts.push(part);
    }
    parts
}

/// The words that start an item, which a `,` at depth zero does not end, as it ends a field, a
/// variant or an arm.
const ITEM_WORDS: [&str; 15] = [
    "fn",
    "struct",
    "enum",
    "union",
    "impl",
    "mod",
    "trait",
    "type",
    "const",
    "static",
    "use",
    "extern",
    "unsafe",
    "async",
    "macro_rules",
];

/// Whether the code after a test attribute at `from` starts an item, past its other attributes
/// and its `pub`.
fn starts_an_item(code: &str, from: usize) -> bool {
    let mut rest = code[from..].trim_start();
    loop {
        if rest.starts_with("#[") {
            let close = rest.find(']').map_or(rest.len(), |at| at + 1);
            rest = rest[close..].trim_start();
        } else if let Some(after) = rest.strip_prefix("pub") {
            rest = after.trim_start();
            if rest.starts_with('(') {
                let close = rest.find(')').map_or(rest.len(), |at| at + 1);
                rest = rest[close..].trim_start();
            }
        } else {
            break;
        }
    }
    let word: String = rest
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect();
    ITEM_WORDS.contains(&word.as_str())
}

/// The text of `blanked` with each item under a `cfg` that needs `test` blanked to its end: the
/// `;` of an item with no body, the brace that closes its body, or the `,` after a field, a
/// variant or an arm. A bracket that closes the scope around it ends it too, and stays.
fn without_tests(blanked: &str) -> String {
    let bytes = blanked.as_bytes();
    let mut out = bytes.to_vec();
    let mut from = 0;
    while let Some(at) = blanked[from..].find("#[cfg(") {
        let start = from + at;
        let open = start + "#[cfg".len();
        let mut depth = 0usize;
        let mut close = open;
        for (offset, byte) in bytes[open..].iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close = open + offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        from = close + 1;
        if close == open || !needs_test(&blanked[open + 1..close]) {
            continue;
        }
        if bytes.get(from) == Some(&b']') {
            from += 1;
        }
        let item = starts_an_item(blanked, from);
        let mut end = from;
        let mut depth = 0usize;
        while end < bytes.len() {
            match bytes[end] {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' if depth == 0 => break,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end += 1;
                        break;
                    }
                }
                b')' | b']' => depth -= 1,
                b';' if depth == 0 => {
                    end += 1;
                    break;
                }
                b',' if depth == 0 && !item => break,
                _ => {}
            }
            end += 1;
        }
        for byte in &mut out[start..end.min(bytes.len())] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(out).expect("the text is UTF-8")
}

/// The full paths of the `use` tree `tree` under `prefix`, each with the name it binds: a group,
/// a nested group, `self`, a rename by `as` and a glob, whose name is `*`.
fn expand(prefix: &str, tree: &str, into: &mut Vec<(String, String)>) {
    let tree = tree.trim();
    let tree = if prefix.is_empty() {
        tree.trim_start_matches("::").trim_start()
    } else {
        tree
    };
    if let Some(open) = tree.find('{') {
        let base = tree[..open].trim().trim_end_matches("::");
        let inner = &tree[open + 1..tree.rfind('}').expect("a closed group")];
        let prefix = join(prefix, base);
        for part in split_top(inner) {
            expand(&prefix, &part, into);
        }
        return;
    }
    let (path, alias) = match tree.split_once(" as ") {
        Some((path, alias)) => (path.trim(), Some(alias.trim())),
        None => (tree, None),
    };
    let full = if path == "self" {
        prefix.to_owned()
    } else {
        join(prefix, path)
    };
    let name = match alias {
        Some(alias) => alias.to_owned(),
        None if path.ends_with('*') => "*".to_owned(),
        None => full.rsplit("::").next().unwrap_or_default().to_owned(),
    };
    into.push((name, full));
}

fn join(prefix: &str, path: &str) -> String {
    match (prefix.is_empty(), path.is_empty()) {
        (true, _) => path.to_owned(),
        (_, true) => prefix.to_owned(),
        _ => format!("{prefix}::{path}"),
    }
}

/// The paths of the disk that write, make, move, link, remove or change a file or a directory, or
/// walk a directory, as full paths: a refused path or any path below one.
const REFUSED: &[&str] = &[
    "std::fs::write",
    "std::fs::create_dir",
    "std::fs::create_dir_all",
    "std::fs::rename",
    "std::fs::remove_file",
    "std::fs::remove_dir",
    "std::fs::remove_dir_all",
    "std::fs::hard_link",
    "std::fs::soft_link",
    "std::fs::copy",
    "std::fs::set_permissions",
    "std::fs::read_dir",
    "std::fs::DirBuilder",
    "std::fs::File::create",
    "std::fs::File::create_new",
    "std::fs::File::options",
    "std::fs::File::set_len",
    "std::fs::File::set_permissions",
    "std::fs::File::set_times",
    "std::fs::File::set_modified",
    "std::fs::OpenOptions",
    "std::path::Path::read_dir",
    "std::path::PathBuf::read_dir",
    "std::os::unix::fs::symlink",
    "std::os::unix::fs::chown",
    "std::os::unix::fs::fchown",
    "std::os::unix::fs::lchown",
    "std::os::unix::fs::FileExt",
    "std::os::unix::fs::DirBuilderExt",
    "tokio::fs",
    "file_io::atomic",
    "rustix::fs::mkdir",
    "rustix::fs::mkdirat",
    "rustix::fs::mknodat",
    "rustix::fs::mkfifoat",
    "rustix::fs::unlink",
    "rustix::fs::unlinkat",
    "rustix::fs::rmdir",
    "rustix::fs::rename",
    "rustix::fs::renameat",
    "rustix::fs::renameat_with",
    "rustix::fs::link",
    "rustix::fs::linkat",
    "rustix::fs::symlink",
    "rustix::fs::symlinkat",
    "rustix::fs::chmod",
    "rustix::fs::chmodat",
    "rustix::fs::fchmod",
    "rustix::fs::fchmodat",
    "rustix::fs::chown",
    "rustix::fs::chownat",
    "rustix::fs::fchown",
    "rustix::fs::fchownat",
    "rustix::fs::utimensat",
    "rustix::fs::futimens",
    "rustix::fs::truncate",
    "rustix::fs::ftruncate",
    "rustix::fs::fallocate",
    "rustix::fs::copy_file_range",
    "rustix::fs::sendfile",
    "rustix::fs::ioctl_ficlone",
    "rustix::fs::setxattr",
    "rustix::fs::fsetxattr",
    "rustix::fs::lsetxattr",
    "rustix::fs::removexattr",
    "rustix::fs::fremovexattr",
    "rustix::fs::lremovexattr",
    "rustix::fs::Dir",
    "rustix::fs::RawDir",
    "rustix::fs::OFlags::CREATE",
    "rustix::fs::OFlags::WRONLY",
    "rustix::fs::OFlags::RDWR",
    "rustix::io::write",
    "rustix::io::pwrite",
    "rustix::io::writev",
    "rustix::io::pwritev",
    "rustix::io::pwritev2",
];

/// The methods of a path or of an open file that walk a directory, or change a file that the
/// handle opened to read: each is refused where it is called, whatever its receiver.
const REFUSED_METHODS: [&str; 7] = [
    "read_dir",
    "create_dir",
    "create_dir_all",
    "set_permissions",
    "set_times",
    "set_modified",
    "set_len",
];

/// The open flags that write, beyond those of [`REFUSED`].
const WRITING_FLAGS: [&str; 3] = ["TRUNC", "APPEND", "TMPFILE"];

/// Whether `path` is a refused path or below one.
fn refused(path: &str) -> bool {
    let flag = path
        .strip_prefix("rustix::fs::OFlags::")
        .is_some_and(|flag| WRITING_FLAGS.contains(&flag));
    flag || REFUSED
        .iter()
        .any(|refused| path == *refused || path.starts_with(&format!("{refused}::")))
}

/// What the scan refuses in the production source `source`: each path of the disk that writes or
/// walks, by its words in the source.
fn writes_in(source: &str) -> Vec<String> {
    let code = without_tests(&blank(source));
    let mut bindings: BTreeMap<String, String> = BTreeMap::new();
    let mut found = Vec::new();
    // The `use` declarations, each to its `;`.
    let use_line = use_trees(&code);
    for tree in &use_line {
        let mut paths = Vec::new();
        expand("", tree, &mut paths);
        for (name, full) in paths {
            if name == "*" {
                let module = full.trim_end_matches("::*").to_owned();
                if REFUSED.iter().any(|refused| {
                    refused.starts_with(&format!("{module}::")) || *refused == module
                }) {
                    found.push(format!("a glob of {module}"));
                }
            } else if refused(&full) {
                found.push(format!("use {full}"));
            } else {
                bindings.insert(name, full);
            }
        }
    }
    for path in paths_in(&code) {
        let resolved = if let Some(absolute) = path.strip_prefix("::") {
            absolute.to_owned()
        } else {
            let first = path.split("::").next().unwrap_or_default();
            match bindings.get(first) {
                Some(full) => format!("{full}{}", &path[first.len()..]),
                None => path.clone(),
            }
        };
        if refused(&resolved) {
            found.push(resolved);
        }
    }
    found.extend(
        methods_in(&code)
            .into_iter()
            .map(|method| format!("a call of .{method}(")),
    );
    found
}

/// Each method of [`REFUSED_METHODS`] that `code` calls: the name after a `.`, then its `(`.
fn methods_in(code: &str) -> Vec<&'static str> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    for method in REFUSED_METHODS {
        let call = format!(".{method}");
        let mut from = 0;
        while let Some(at) = code[from..].find(&call) {
            let end = from + at + call.len();
            from = end;
            let whole = bytes
                .get(end)
                .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_');
            let rest = code[end..].trim_start();
            if whole && (rest.starts_with('(') || rest.starts_with("::<")) {
                found.push(method);
            }
        }
    }
    found
}

/// The trees of the `use` declarations of `code`, with `pub` and its scope left out.
fn use_trees(code: &str) -> Vec<String> {
    let mut trees = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("use ") {
        let start = from + at;
        from = start + 4;
        let before = code[..start].trim_end();
        let starts_item = before.is_empty()
            || before.ends_with(';')
            || before.ends_with('{')
            || before.ends_with('}')
            || before.ends_with(']')
            || before.ends_with("pub")
            || before.ends_with(')');
        let after_word = code[..start]
            .chars()
            .last()
            .is_none_or(|character| !character.is_alphanumeric() && character != '_');
        if !(starts_item && after_word) {
            continue;
        }
        let Some(end) = code[from..].find(';') else {
            break;
        };
        trees.push(
            code[from..from + end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        );
        from += end;
    }
    trees
}

/// Each path of `code` with two segments or more, such as `std::fs::write` or `fs::write`. A path
/// from the root of the crates, such as `::std::fs::write`, keeps its leading `::`.
fn paths_in(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut paths = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let absolute = i >= 2
            && bytes[i - 2..i] == *b"::"
            && (i == 2 || !(word(bytes[i - 3]) || matches!(bytes[i - 3], b':' | b'>')));
        if !word(bytes[i]) || (i > 0 && (word(bytes[i - 1]) || bytes[i - 1] == b':') && !absolute) {
            i += 1;
            continue;
        }
        let start = if absolute { i - 2 } else { i };
        let mut end = i;
        loop {
            while end < bytes.len() && word(bytes[end]) {
                end += 1;
            }
            if bytes[end..].starts_with(b"::") && bytes.get(end + 2).is_some_and(|byte| word(*byte))
            {
                end += 2;
            } else {
                break;
            }
        }
        let path = &code[start..end];
        if path.contains("::") {
            paths.push(path.to_owned());
        }
        i = end.max(i + 1);
    }
    paths
}

/// The production files of `src`: each file that no test module declares, by its name or its
/// folder.
fn production_files() -> Vec<PathBuf> {
    fn walk(directory: &Path, into: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "tests") {
                    walk(&path, into);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name != "tests.rs" && !name.ends_with("_tests.rs") {
                    into.push(path);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(&here().join("src"), &mut files);
    files.sort();
    files
}

/// ADR point 1 of the crate: no production file writes a file or walks a directory. Break: a
/// `std::fs::write` in `src/defaults.rs`.
#[test]
fn settings_writes_no_file_and_walks_no_directory() {
    let files = production_files();
    assert!(
        files.len() > 50,
        "the scan found the sources: {}",
        files.len()
    );
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for write in writes_in(&text) {
            found.push(format!("{}: {write}", file.display()));
        }
    }
    assert!(found.is_empty(), "settings writes:\n{}", found.join("\n"));
}

/// Each form of a write is found, and the read with no link followed of `read.rs` passes: a path
/// from the root of the crates, a call of `rustix` that changes a file or walks a directory, a
/// method of a path or a file that does, and a write after a field, a variant or an arm under a
/// test `cfg`. Breaks: a group of a `use` not expanded; a rename not followed; a glob not
/// refused; the flags of an open not read; the body of a test module read as production; a
/// leading `::` not read; the methods not scanned; a test field read to the end of the file.
#[test]
fn each_form_of_a_write_is_found() {
    let forms = [
        "use std::fs;\nfn a(p: &Path) { fs::write(p, b\"x\").unwrap(); }\n",
        "use std::fs::{self as f};\nfn a() { f::rename(\"a\", \"b\").unwrap(); }\n",
        "fn a() { std::fs::File::create(\"x\").unwrap(); }\n",
        "use std::fs::File;\nfn a() { File::options(); }\n",
        "use file_io::{atomic};\nfn a() { atomic::write(); }\n",
        "use file_io::atomic as w;\nfn a() { w::write(); }\n",
        "use file_io::atomic::*;\nfn a() {}\n",
        "fn a() { rustix::fs::open(p, rustix::fs::OFlags::CREATE | rustix::fs::OFlags::WRONLY, m); }\n",
        "use rustix::fs::{OFlags};\nfn a() { let f = OFlags::TRUNC; }\n",
        "fn a() { rustix::fs::unlinkat(d, p, f); }\n",
        "fn a() { rustix::fs::renameat(a, b, c, d); }\n",
        "fn a() { rustix::fs::mkdirat(d, p, m); }\n",
        "fn a(p: &Path) { for e in std::fs::read_dir(p) {} }\n",
        "use std::{fs::{self, OpenOptions}};\nfn a() { OpenOptions::new(); }\n",
        "#[cfg(not(test))]\nfn a() { std::fs::write(\"x\", \"\").unwrap(); }\n",
        "fn a() { ::std::fs::write(\"x\", \"\").unwrap(); }\n",
        "use ::std::fs as f;\nfn a() { f::remove_file(\"x\").unwrap(); }\n",
        "use ::std::{fs::OpenOptions};\nfn a() { OpenOptions::new(); }\n",
        "fn a() { rustix::fs::chmodat(d, p, m, f); }\n",
        "use rustix::fs::{self as rfs};\nfn a() { rfs::utimensat(d, p, t, f); }\n",
        "fn a() { let d = rustix::fs::RawDir::new(fd, buf); }\n",
        "use rustix::fs::RawDir;\nfn a() {}\n",
        "fn a(fd: &OwnedFd) { rustix::io::write(fd, b\"x\"); }\n",
        "fn a() { rustix::fs::setxattr(p, n, v, f); }\n",
        "fn a() { rustix::fs::mkfifoat(d, p, m); }\n",
        "fn a(p: &Path) { for e in p.read_dir() {} }\n",
        "fn a(p: &Path) { for e in p\n    .read_dir()\n    .unwrap() {} }\n",
        "fn a(f: &File, m: Permissions) { f.set_permissions(m); }\n",
        "fn a(f: &File, t: FileTimes) { f.set_times(t); }\n",
        "use std::path::Path;\nfn a(p: &Path) { Path::read_dir(p); }\n",
        "fn a(p: &Path) { std::fs::DirBuilder::new().create(p); }\n",
        "struct S {\n    #[cfg(test)]\n    a: u8\n}\nfn b() { std::fs::write(\"x\", \"\").unwrap(); }\n",
        "enum E { #[cfg(test)] A, B }\nfn b() { std::fs::write(\"x\", \"\").unwrap(); }\n",
        "fn c(x: u8) -> u8 { match x { #[cfg(test)] 0 => 1, _ => 2 } }\n\
         fn b() { std::fs::remove_file(\"x\").unwrap(); }\n",
        "fn c() { let v = [#[cfg(test)] 1]; std::fs::write(\"x\", \"\").unwrap(); }\n",
    ];
    for form in forms {
        assert!(!writes_in(form).is_empty(), "not found:\n{form}");
    }
    let read = std::fs::read_to_string(here().join("src/read.rs")).unwrap();
    assert_eq!(
        writes_in(&read),
        Vec::<String>::new(),
        "the read of one file"
    );
    let passing = [
        "#[cfg(test)]\nmod tests {\n    fn a() { std::fs::write(\"x\", \"\").unwrap(); }\n}\n",
        "#[cfg(all(test, unix))]\nfn a() { std::fs::create_dir(\"x\").unwrap(); }\n",
        "// std::fs::write(\"x\", \"\")\nfn a() { let note = \"std::fs::write\"; }\n",
        "fn a(p: &Path) { std::fs::read_to_string(p); std::fs::symlink_metadata(p); }\n",
        "#[cfg(test)]\nfn h<A, B>(a: A, b: B) { std::fs::write(\"x\", \"\").unwrap(); }\n",
        "#[cfg(test)]\npub(crate) fn h(a: u8, b: u8) { std::fs::write(\"x\", \"\").unwrap(); }\n",
        "fn a(p: &Path) { p.read_dirs(); p.metadata(); let x = \".read_dir(\"; }\n",
        "fn a(v: Vec<u8>) { v::std::fs::write(); }\n",
    ];
    for form in passing {
        assert_eq!(writes_in(form), Vec::<String>::new(), "{form}");
    }
}

/// The macros of `tracing` that make an event or a span.
const EVENT_MACROS: [&str; 12] = [
    "trace",
    "debug",
    "info",
    "warn",
    "error",
    "event",
    "span",
    "trace_span",
    "debug_span",
    "info_span",
    "warn_span",
    "error_span",
];

/// An event or a span of `tracing` in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    /// A macro, with the place of its opening bracket.
    Macro(usize),
    /// An `#[instrument]`, with the place of the `(` of its arguments where it has some.
    Instrument(Option<usize>),
}

/// The names under which `code` names the crate `tracing` itself: `tracing`, and each name that a
/// `use` gives it, such as `tr` of `use tracing as tr`.
fn tracing_modules(code: &str) -> BTreeSet<String> {
    let mut modules = BTreeSet::from(["tracing".to_owned()]);
    for tree in use_trees(code) {
        let mut paths = Vec::new();
        expand("", &tree, &mut paths);
        modules.extend(
            paths
                .into_iter()
                .filter(|(_, full)| full == "tracing")
                .map(|(name, _)| name),
        );
    }
    modules
}

/// The names under which `code` calls each macro of `tracing`, the name of the macro to the
/// macro: its own name, and each name that a `use` of `tracing` gives it.
fn tracing_names(code: &str) -> BTreeMap<String, &'static str> {
    let mut names: BTreeMap<String, &'static str> = EVENT_MACROS
        .into_iter()
        .chain(["instrument"])
        .map(|name| (name.to_owned(), name))
        .collect();
    for tree in use_trees(code) {
        let mut paths = Vec::new();
        expand("", &tree, &mut paths);
        for (name, full) in paths {
            let Some(item) = full.strip_prefix("tracing::") else {
                continue;
            };
            if let Some(known) = EVENT_MACROS
                .into_iter()
                .chain(["instrument"])
                .find(|known| *known == item)
            {
                names.insert(name, known);
            }
        }
    }
    names
}

/// The events and the spans of `code`, each with the name it is called by.
fn events_in(code: &str) -> Vec<(Event, String)> {
    let bytes = code.as_bytes();
    let word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let modules = tracing_modules(code);
    let mut found = Vec::new();
    for (name, known) in tracing_names(code) {
        let mut from = 0;
        while let Some(at) = code[from..].find(&name) {
            let start = from + at;
            from = start + name.len();
            let before = start.checked_sub(1).map(|at| &bytes[at]);
            if before.is_some_and(word) || bytes.get(from).is_some_and(word) {
                continue;
            }
            if known == "instrument" {
                let head = code[..start].trim_end();
                let head = head.strip_suffix("::").map_or(head, |qualified| {
                    let qualified = qualified.trim_end();
                    modules
                        .iter()
                        .find_map(|module| qualified.strip_suffix(module.as_str()))
                        .filter(|rest| !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                        .unwrap_or(qualified)
                });
                let head = head.trim_end();
                let head = head.strip_suffix("::").unwrap_or(head).trim_end();
                if head.ends_with("#[") {
                    let rest = code[from..].trim_start();
                    let open = rest.starts_with('(').then(|| code.len() - rest.len());
                    found.push((Event::Instrument(open), name.clone()));
                }
                continue;
            }
            let Some(rest) = code[from..].strip_prefix('!') else {
                continue;
            };
            let rest = rest.trim_start();
            if rest.starts_with(['(', '[', '{']) {
                found.push((Event::Macro(code.len() - rest.len()), format!("{name}!")));
            }
        }
    }
    found.sort();
    found
}

/// The target that the event at `open` of `source` names, read from the source itself, where the
/// first argument is `target: "..."`.
fn target_of(source: &str, open: usize) -> Option<String> {
    let rest = source[open + 1..].trim_start();
    let rest = rest
        .strip_prefix("target")?
        .trim_start()
        .strip_prefix(':')?;
    let rest = rest.trim_start().strip_prefix('"')?;
    Some(rest[..rest.find('"')?].to_owned())
}

/// The target that the arguments of an `#[instrument]` at `open` name, as `target = "..."` among
/// them: the structure is read from `code`, and the text of the string from `source`.
fn instrument_target(source: &str, code: &str, open: usize) -> Option<String> {
    let bytes = code.as_bytes();
    let mut depth = 0usize;
    let mut part = open + 1;
    let mut at = open + 1;
    while at < bytes.len() {
        let ends = match bytes[at] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                false
            }
            b')' | b']' | b'}' if depth == 0 => true,
            b')' | b']' | b'}' => {
                depth -= 1;
                false
            }
            b',' => depth == 0,
            _ => false,
        };
        if ends {
            let text = code[part..at].trim_start();
            let skipped = code[part..at].len() - text.len();
            if let Some(value) = text.strip_prefix("target") {
                let value = value.trim_start();
                if value.starts_with('=') && !value.starts_with("==") {
                    let quote = part + skipped + text.find('"')?;
                    let close = quote + 1 + code[quote + 1..].find('"')?;
                    return Some(source[quote + 1..close].to_owned());
                }
            }
            if bytes[at] != b',' {
                return None;
            }
            part = at + 1;
        }
        at += 1;
    }
    None
}

/// The target that a file of `src` at `relative` keeps: `config::` and the path of its module.
fn module_target(relative: &Path) -> String {
    let mut parts: Vec<String> = relative
        .with_extension("")
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts
        .last()
        .is_some_and(|last| last == "lib" || last == "mod")
    {
        parts.pop();
    }
    std::iter::once("config".to_owned())
        .chain(parts)
        .collect::<Vec<_>>()
        .join("::")
}

/// What the scan refuses in the production source `source` of the module file `relative`: each
/// event, span or `#[instrument]` with no target, or a target other than the one of its module.
fn targets_refused(source: &str, relative: &Path) -> Vec<String> {
    let code = without_tests(&blank(source));
    let want = module_target(relative);
    events_in(&code)
        .into_iter()
        .filter_map(|(event, name)| {
            let (target, at) = match event {
                Event::Macro(open) => (target_of(source, open), open),
                Event::Instrument(Some(open)) => (instrument_target(source, &code, open), open),
                Event::Instrument(None) => (None, 0),
            };
            match target {
                Some(target) if target == want => None,
                other => Some(format!("{name} at {at}: {other:?}, wanted {want}")),
            }
        })
        .collect()
}

/// Each event and span of the production code keeps its target of `config`, so a filter
/// `config` of an operator covers it. Break: the target of the event of `zones.rs` at the warning
/// of a master file dropped.
#[test]
fn each_event_keeps_its_target_of_config() {
    let src = here().join("src");
    let mut found = Vec::new();
    let mut events = 0;
    for file in production_files() {
        let text = std::fs::read_to_string(&file).unwrap();
        let relative = file.strip_prefix(&src).unwrap();
        events += events_in(&without_tests(&blank(&text))).len();
        for refused in targets_refused(&text, relative) {
            found.push(format!("{}: {refused}", relative.display()));
        }
    }
    assert!(events >= 9, "the scan found the events: {events}");
    assert!(
        found.is_empty(),
        "events with another target:\n{}",
        found.join("\n")
    );
}

/// An event with no target, with the target `config` alone, or with the target of another module
/// is refused, under its own name or a name that a `use` gives it, and so is an `#[instrument]`
/// with no target or another one. The target of its module passes, in an event and in the
/// arguments of an `#[instrument]`. Breaks: the target read anywhere in the event; a target that
/// only starts with `config` taken; the names of a `use` of `tracing` not read; a rename of the
/// crate `tracing` not read; the target of an `#[instrument]` not read.
#[test]
fn each_form_of_a_lost_target_is_found() {
    let zones = Path::new("zones/catalog_member.rs");
    let refused = [
        "fn a() { tracing::warn!(zone = %id, \"a warning\"); }\n",
        "fn a() { tracing::warn!(target: \"config\", \"a warning\"); }\n",
        "fn a() { warn!(target: \"config::zones\", \"a warning\"); }\n",
        "fn a() { let span = tracing::info_span!(\"a span\"); }\n",
        "#[tracing::instrument]\nfn a() {}\n",
        "use tracing::warn as w;\nfn a() { w!(\"a warning\"); }\n",
        "use ::tracing::{info as note};\nfn a() { note!(target: \"config\", \"a note\"); }\n",
        "use tracing::{self, debug_span as s};\nfn a() { let span = s!(\"a span\"); }\n",
        "fn a() { tracing::warn! { \"a warning\" }; }\n",
        "use tracing::instrument;\n#[instrument(skip(x))]\nfn a(x: u8) {}\n",
        "#[tracing::instrument(target = \"config\")]\nfn a() {}\n",
        "#[::tracing::instrument(fields(target = 1))]\nfn a() {}\n",
        "use tracing::instrument as traced;\n#[traced(level = \"debug\")]\nfn a() {}\n",
        "use tracing::instrument as traced;\n#[traced]\nfn a() {}\n",
        "use tracing as tr;\n#[tr::instrument]\nfn a() {}\n",
        "use tracing as tr;\n#[tr::instrument(target = \"config\")]\nfn a() {}\n",
        "use ::tracing::{self as tr};\n#[tr::instrument(skip_all)]\nfn a() {}\n",
    ];
    for form in refused {
        assert!(
            !targets_refused(form, zones).is_empty(),
            "not found:\n{form}"
        );
    }
    let kept = [
        "fn a() { tracing::warn!(target: \"config::zones::catalog_member\", \"a\"); }\n\
         #[cfg(test)]\nmod tests {\n    fn b() { tracing::warn!(\"in a test\"); }\n}\n",
        "#[tracing::instrument(skip_all, target = \"config::zones::catalog_member\")]\nfn a() {}\n",
        "use tracing::{instrument, warn as w};\n\
         #[instrument(target = \"config::zones::catalog_member\", fields(a = 1))]\n\
         fn a() { w!(target: \"config::zones::catalog_member\", \"a\"); }\n",
        "use tracing::instrument as traced;\n\
         #[traced(target = \"config::zones::catalog_member\")]\nfn a() {}\n",
        "use tracing as tr;\n#[tr::instrument(target = \"config::zones::catalog_member\")]\nfn a() {}\n",
        "#[error(\"a refusal\")]\nstruct E;\nfn a() { let level = \"warn!(\"; }\n",
    ];
    for form in kept {
        assert_eq!(targets_refused(form, zones), Vec::<String>::new(), "{form}");
    }
    assert_eq!(module_target(Path::new("zones.rs")), "config::zones");
    assert_eq!(module_target(Path::new("lib.rs")), "config");
}
