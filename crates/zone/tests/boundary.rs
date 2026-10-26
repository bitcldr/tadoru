//! The crates that `zone` may name. It depends on `dns-proto` and on crates outside the workspace
//! alone, so its fuzz build stays small and no crate of the server leaks into the pure engine
//! (ADR-073, `docs/00-project/01-architecture.md`). Review found `tadoru-core` added for the rule
//! of the addresses that a query can go to, which lives in `dns-proto`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The packages of the workspace, other than `zone` and `dns-proto`, that `manifest` names in any
/// table of dependencies: `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]`, and
/// the same tables under each `[target.*]`. A renamed dependency names its package with
/// `package`, and a path dependency names a crate of the workspace by its directory. `workspace`
/// is the text of the manifest of the workspace, whose path dependencies are its packages.
fn server_crates_named(manifest: &str, workspace: &str) -> Vec<String> {
    let workspace: toml::Table = workspace.parse().expect("the manifest of the workspace");
    let packages: Vec<String> = workspace["workspace"]["dependencies"]
        .as_table()
        .expect("the dependencies of the workspace")
        .iter()
        .filter(|(_, value)| value.get("path").is_some())
        .map(|(name, _)| name.clone())
        .filter(|name| name != "zone" && name != "dns-proto")
        .collect();
    let manifest: toml::Table = manifest.parse().expect("a manifest");
    const TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables: Vec<&toml::Table> = TABLES
        .iter()
        .filter_map(|key| manifest.get(*key)?.as_table())
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            tables.extend(TABLES.iter().filter_map(|key| target.get(*key)?.as_table()));
        }
    }
    let mut named = Vec::new();
    for table in tables {
        for (key, value) in table {
            let package = value
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(key);
            if packages.iter().any(|name| name == package) {
                named.push(package.to_string());
            }
            if let Some(path) = value.get("path").and_then(toml::Value::as_str)
                && !path.trim_end_matches('/').ends_with("dns-proto")
            {
                named.push(path.to_string());
            }
        }
    }
    named
}

const WORKSPACE: &str = include_str!("../../../Cargo.toml");

#[test]
fn zone_names_no_crate_of_the_server() {
    assert_eq!(
        server_crates_named(include_str!("../Cargo.toml"), WORKSPACE),
        Vec::<String>::new()
    );
}

/// A dependency hidden as a table, under a new name, under a target, or in the tables of tests is
/// found. A dependency outside the workspace, and another order, are not refused.
#[test]
fn a_hidden_crate_of_the_server_is_found() {
    for hidden in [
        "[dependencies.tadoru-core]\nworkspace = true\n",
        "[dependencies]\ncore = { package = \"tadoru-core\", workspace = true }\n",
        "[target.'cfg(unix)'.dependencies]\ntadoru-core.workspace = true\n",
        "[dev-dependencies]\ntadoru-core = { workspace = true }\n",
        "[build-dependencies]\nrules = { path = \"../core\" }\n",
    ] {
        assert!(
            !server_crates_named(hidden, WORKSPACE).is_empty(),
            "{hidden}"
        );
    }
    let harmless = "[dependencies]\nserde = \"1\"\nblake3.workspace = true\n\
                    dns-proto.workspace = true\nthiserror.workspace = true\n";
    assert_eq!(
        server_crates_named(harmless, WORKSPACE),
        Vec::<String>::new()
    );
}

/// The paths that `text` takes files from: the path of each `#[path]` of a module, and of each
/// `include!`, `include_str!` and `include_bytes!` of a literal.
fn taken_paths(text: &str) -> Vec<String> {
    let markers = [
        "#[path = \"",
        "include!(\"",
        "include_str!(\"",
        "include_bytes!(\"",
    ];
    let mut paths = Vec::new();
    for marker in markers {
        for (at, _) in text.match_indices(marker) {
            let rest = &text[at + marker.len()..];
            let end = rest.find('"').expect("a closing quote");
            paths.push(rest[..end].to_string());
        }
    }
    paths
}

/// `path` with each `.` and `..` taken out, by its text alone.
fn normal(path: &std::path::Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out
}

/// The Rust sources under `directory`.
fn sources(directory: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// No source of `zone` takes a file from another crate of the workspace. The path of a module and
/// of an include stays out of the directory of every other crate, from its library, its tests, its
/// benchmarks and its fuzz targets. The manifest of the workspace belongs to no crate. A test of
/// `zone` once took the harness of the memory tests from `config/src`, which `zone` must never
/// name (review RJF-002).
#[test]
fn no_source_takes_a_file_of_another_crate() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = normal(&root.join("../.."));
    let mut others: Vec<std::path::PathBuf> = std::fs::read_dir(workspace.join("crates"))
        .expect("the crates")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir() && path != root)
        .collect();
    others.push(workspace.join("tadoru"));
    assert!(
        others.contains(&workspace.join("crates/config")),
        "{others:?}"
    );
    let mut found = Vec::new();
    for directory in ["src", "tests", "benches", "fuzz/fuzz_targets"] {
        sources(&root.join(directory), &mut found);
    }
    let mut taken = Vec::new();
    for source in &found {
        let text = std::fs::read_to_string(source).expect("a source");
        let directory = source.parent().expect("a directory");
        for path in taken_paths(&text) {
            let file = normal(&directory.join(&path));
            let other = others.iter().find(|other| file.starts_with(other));
            assert!(
                other.is_none(),
                "{} takes {path}, in {other:?}",
                source.display()
            );
            taken.push(file);
        }
    }
    // The control: the scan sees the includes that are there.
    for held in [
        "tests/support/peak.rs",
        "tests/support/stub_rules.rs",
        "tests/support/mark_rules.rs",
    ] {
        assert!(taken.contains(&root.join(held)), "{held}: {taken:?}");
    }
}
