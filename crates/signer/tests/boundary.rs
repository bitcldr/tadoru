//! The crates that `signer` names, the crates that name it, and the crates that never reach it.
//! `signer` holds private keys, so no crate of the query path can reach it, by its own manifest or
//! through a crate that it names. The test reads the manifest of each crate of the workspace, in
//! each table and under each `[target.*]`, and resolves a rename by `package =`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const ALL: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// The tables that a build of a crate takes. Its dev-dependencies build only its own tests.
const BUILT: [&str; 2] = ["dependencies", "build-dependencies"];

/// The crates that can name `signer`: the one that hands a key to a zone, the one that writes the
/// key files, the one that runs the tasks, and the binary.
const CAN_NAME: [&str; 4] = ["config", "front", "tasks", "tadoru"];

/// The crates that answer a query.
const QUERY_PATH: [&str; 3] = ["pipeline", "server", "resolver"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn table(path: &Path) -> toml::Table {
    let text = std::fs::read_to_string(path).unwrap();
    text.parse().unwrap()
}

/// The package of each crate of `crates/`, the binary and `xtask`, with its manifest.
fn members() -> BTreeMap<String, toml::Table> {
    let mut directories: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    directories.extend([root().join("tadoru"), root().join("xtask")]);
    directories
        .into_iter()
        .map(|directory| directory.join("Cargo.toml"))
        .filter(|path| path.is_file())
        .map(|path| table(&path))
        .map(|manifest| {
            let name = manifest["package"]["name"].as_str().unwrap().to_owned();
            (name, manifest)
        })
        .collect()
}

/// The package that an entry names: its `package` key, else the package in the folder that its path
/// ends with, else its key. A folder can have another name than its package: `crates/core` holds
/// `tadoru-core`.
fn package(key: &str, entry: &toml::Value) -> String {
    let field = |name| entry.get(name).and_then(toml::Value::as_str);
    if let Some(package) = field("package") {
        return package.to_owned();
    }
    let Some(folder) = field("path").and_then(|path| path.trim_end_matches('/').rsplit('/').next())
    else {
        return key.to_owned();
    };
    let manifest = root().join("crates").join(folder).join("Cargo.toml");
    match manifest.is_file() {
        true => table(&manifest)["package"]["name"]
            .as_str()
            .unwrap()
            .to_owned(),
        false => folder.to_owned(),
    }
}

/// The packages that `manifest` names in the tables `kinds`. An entry with `workspace = true` is
/// read from `inherited`, the dependencies of the workspace.
fn named(manifest: &toml::Table, kinds: &[&str], inherited: &toml::Table) -> BTreeSet<String> {
    let mut scopes = vec![manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values().filter_map(toml::Value::as_table));
    }
    let mut found = BTreeSet::new();
    for scope in scopes {
        for entries in kinds.iter().filter_map(|kind| scope.get(*kind)?.as_table()) {
            for (key, value) in entries {
                let shared = value.get("workspace").and_then(toml::Value::as_bool) == Some(true);
                let entry = if shared { &inherited[key] } else { value };
                found.insert(package(key, entry));
            }
        }
    }
    found
}

/// The crates of `members` that a build of `from` takes, through each crate that it takes.
fn reached(
    from: &str,
    members: &BTreeMap<String, toml::Table>,
    inherited: &toml::Table,
) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut next = vec![from.to_owned()];
    while let Some(manifest) = next.pop().and_then(|name| members.get(&name)) {
        for name in named(manifest, &BUILT, inherited) {
            if members.contains_key(&name) && found.insert(name.clone()) {
                next.push(name);
            }
        }
    }
    found
}

fn inherited() -> toml::Table {
    let workspace = table(&root().join("Cargo.toml"));
    workspace["workspace"]["dependencies"]
        .as_table()
        .unwrap()
        .clone()
}

/// Break: `tadoru-core.workspace = true` in a table of this crate, whose folder has another name.
#[test]
fn signer_names_dns_proto_and_zone_alone() {
    let members = members();
    let found: Vec<String> = named(&members["signer"], &ALL, &inherited())
        .into_iter()
        .filter(|name| members.contains_key(name))
        .collect();
    assert_eq!(found, ["dns-proto", "zone"]);
}

/// Break: `signer.workspace = true` in `[dev-dependencies]` of `pipeline`.
#[test]
fn four_crates_can_name_signer() {
    let members = members();
    let inherited = inherited();
    for name in CAN_NAME {
        assert!(members.contains_key(name), "the workspace has {name}");
    }
    let wrong: Vec<&String> = members
        .iter()
        .filter(|(name, _)| !CAN_NAME.contains(&name.as_str()))
        .filter(|(_, manifest)| named(manifest, &ALL, &inherited).contains("signer"))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(wrong, Vec::<&String>::new());
}

/// Break: `config.workspace = true` in `[dependencies]` of `pipeline`, once `config` names
/// `signer`.
#[test]
fn no_crate_of_the_query_path_reaches_signer() {
    let members = members();
    let inherited = inherited();
    for name in QUERY_PATH {
        let reached = reached(name, &members, &inherited);
        // The control: the scan follows the edges.
        assert!(reached.contains("dns-proto"), "{name}: {reached:?}");
        assert!(!reached.contains("signer"), "{name}: {reached:?}");
    }
}

/// A path of two edges counts in the tables of a build, and not through a table of tests.
#[test]
fn a_reach_through_another_crate_is_found() {
    let inherited: toml::Table = "config = { path = \"crates/config\" }\n\
                                  signer = { path = \"crates/signer\" }"
        .parse()
        .unwrap();
    for (table, expected) in [
        ("dependencies", true),
        ("build-dependencies", true),
        ("dev-dependencies", false),
    ] {
        let members: BTreeMap<String, toml::Table> = [
            ("pipeline", format!("[{table}]\nconfig.workspace = true")),
            (
                "config",
                "[dependencies]\nsigner.workspace = true".to_owned(),
            ),
            ("signer", String::new()),
        ]
        .map(|(name, manifest)| (name.to_owned(), manifest.parse().unwrap()))
        .into();
        let reached = reached("pipeline", &members, &inherited);
        assert_eq!(reached.contains("signer"), expected, "{table}");
    }
}

#[test]
fn a_hidden_name_of_signer_is_found() {
    let inherited: toml::Table = "signer = { path = \"crates/signer\" }\n\
                                  keys = { package = \"signer\", path = \"crates/signer\" }\n\
                                  zone = { path = \"crates/zone\" }"
        .parse()
        .unwrap();
    for (manifest, expected) in [
        ("[dependencies]\nsigner.workspace = true", true),
        ("[dev-dependencies]\nkeys.workspace = true", true),
        ("[build-dependencies]\nk = { path = \"../signer/\" }", true),
        (
            "[dependencies.k]\npackage = \"signer\"\npath = \"../x\"",
            true,
        ),
        (
            "[target.'cfg(unix)'.dependencies]\nsigner.workspace = true",
            true,
        ),
        ("[dependencies]\nzone.workspace = true", false),
        ("[features]\nsigner = []", false),
    ] {
        let found = named(&manifest.parse().unwrap(), &ALL, &inherited);
        assert_eq!(found.contains("signer"), expected, "{manifest}");
    }
}

/// Whether a line of code has the word `ring`. A line that starts with `//` is a comment.
fn names_ring(text: &str) -> bool {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .any(|word| word == "ring")
}

#[test]
fn a_line_that_names_ring_is_found() {
    for (line, expected) in [
        ("use ring::digest;", true),
        ("use ring as crypto;", true),
        ("use {ring as crypto, std::fmt};", true),
        ("let digest = ::ring::digest::digest(data);", true),
        ("let text = String::new();", false),
        ("let ring_size = 1;", false),
        ("    // ring::digest makes it.", false),
    ] {
        assert_eq!(names_ring(line), expected, "{line}");
    }
}

/// Break: `use ring as crypto;` in `key.rs`.
#[test]
fn one_source_file_names_ring() {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        assert!(path.is_file(), "this test reads no folder: {path:?}");
        if names_ring(&std::fs::read_to_string(&path).unwrap()) {
            found.push(path.file_name().unwrap().to_owned());
        }
    }
    assert_eq!(found, ["crypto.rs"]);
}
