//! The crates that may name `sqlite-base`: `state` and `query-log` alone, the two crates that own a
//! store. The open of this crate hands out a raw `rusqlite::Connection`, so a crate that names it
//! could read or write a store that it does not own (ADR-378). Every manifest of the repository is
//! read, the tables of the tests and of the fuzz workspaces included.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The manifests that may name this crate, by their path under the repository.
const ALLOWED: [&str; 2] = ["crates/state/Cargo.toml", "crates/query-log/Cargo.toml"];

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// Whether `manifest` names `sqlite-base` in a table of dependencies: `[dependencies]`,
/// `[dev-dependencies]` and `[build-dependencies]`, and the same tables under each `[target.*]`. A
/// renamed dependency names its package with `package`, and a path dependency names the directory.
/// A dependency with `workspace = true` takes its `package` and its `path` from the entry of the
/// same key in `[workspace.dependencies]` of `workspace`, so a rename there is found too.
fn names_this_crate(manifest: &str, workspace: &str) -> bool {
    let workspace: toml::Table = workspace.parse().expect("the manifest of the workspace");
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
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
    tables.iter().any(|table| {
        table.iter().any(|(key, value)| {
            let from_workspace = value
                .get("workspace")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let entry = match from_workspace {
                true => inherited.get(key).unwrap_or(value),
                false => value,
            };
            let package = entry
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(key);
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .is_some_and(|path| path.trim_end_matches('/').ends_with("sqlite-base"));
            package == "sqlite-base" || path
        })
    })
}

/// Every `Cargo.toml` under `directory`, the build output aside.
fn manifests(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                manifests(&path, found);
            }
        } else if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            found.push(path);
        }
    }
}

/// No manifest but those of `state` and `query-log` names this crate, in any table. Break: give
/// `config` a dev-dependency on `sqlite-base`, and this fails.
#[test]
fn only_the_store_crates_name_this_crate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for top in ["crates", "tadoru", "xtask"] {
        manifests(&root.join(top), &mut found);
    }
    assert!(found.len() > 20, "found {} manifests", found.len());
    let mut naming: Vec<String> = found
        .iter()
        .filter(|path| names_this_crate(&std::fs::read_to_string(path).unwrap(), WORKSPACE))
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .display()
                .to_string()
                .replace('\\', "/")
        })
        .collect();
    naming.sort();
    let strangers: Vec<&String> = naming
        .iter()
        .filter(|path| !ALLOWED.contains(&path.as_str()))
        .collect();
    assert!(
        strangers.is_empty(),
        "these name sqlite-base: {strangers:?}"
    );
    assert!(
        naming.iter().any(|path| path == "crates/state/Cargo.toml"),
        "the scan does not find the dependency of state: {naming:?}"
    );
}

/// A dependency hidden as a table, under a new name, under a target, or in the tables of tests is
/// found, and a manifest that names other crates is not.
#[test]
fn a_hidden_dependency_on_this_crate_is_found() {
    for hidden in [
        "[dependencies]\nsqlite-base.workspace = true\n",
        "[dependencies.sqlite-base]\nworkspace = true\n",
        "[dependencies]\nopen = { package = \"sqlite-base\", workspace = true }\n",
        "[target.'cfg(unix)'.dependencies]\nsqlite-base.workspace = true\n",
        "[dev-dependencies]\nsqlite-base = { workspace = true, features = [\"test-support\"] }\n",
        "[build-dependencies]\nbase = { path = \"../sqlite-base\" }\n",
    ] {
        assert!(names_this_crate(hidden, WORKSPACE), "{hidden}");
    }
    let harmless = "[dependencies]\nstate.workspace = true\nrusqlite.workspace = true\n\
                    [dev-dependencies]\ntempfile.workspace = true\n";
    assert!(!names_this_crate(harmless, WORKSPACE));
}

/// A rename or a path that only `[workspace.dependencies]` holds is found where a manifest inherits
/// it, in a plain table and under a target, and the same key with no such entry is not. Break: read
/// the entry of the manifest alone, and the first three cases pass unseen.
#[test]
fn a_dependency_renamed_in_the_workspace_alone_is_found() {
    let workspace = "[workspace]\nmembers = []\n\
                     [workspace.dependencies]\n\
                     open = { package = \"sqlite-base\", path = \"crates/sqlite-base\" }\n\
                     base = { path = \"crates/sqlite-base\" }\n\
                     other = { path = \"crates/other\" }\n";
    for inheriting in [
        "[dependencies]\nopen.workspace = true\n",
        "[target.'cfg(unix)'.dependencies]\nopen = { workspace = true }\n",
        "[dev-dependencies]\nbase.workspace = true\n",
    ] {
        assert!(names_this_crate(inheriting, workspace), "{inheriting}");
    }
    assert!(!names_this_crate(
        "[dependencies]\nother.workspace = true\n",
        workspace
    ));
}
