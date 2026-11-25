//! `zone-store` holds the files of the zones and never the configuration: it reaches no `config`,
//! by its own manifest or through a crate of the workspace that it names. And `state` never reaches
//! `zone-store`, so the stores of SQLite stay below the files of the zones. The test reads each
//! manifest in each table and under each `[target.*]`, and resolves a rename by `package =`, a path
//! and an entry of `[workspace.dependencies]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The manifest of this crate.
const MANIFEST: &str = include_str!("../Cargo.toml");

/// The manifest of `state`, which never reaches this crate.
const STATE: &str = include_str!("../../state/Cargo.toml");

/// Every table of dependencies, for the manifest that a rule names, whose tests build with it too.
const ALL: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// The tables that a build of a crate that the manifest names takes. Its dev-dependencies build
/// only its own tests.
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

/// The crates of the workspace that `manifest` in `base` reaches: those it names in any table,
/// with its inherited entries read from `workspace`, and each crate that a build of one of them
/// takes, to the end.
fn reached(manifest: &str, base: &Path, workspace: &str) -> BTreeSet<String> {
    let members = members();
    let mut found = BTreeSet::new();
    let mut next: Vec<String> = edges(manifest, base, &ALL, workspace)
        .into_iter()
        .filter(|package| members.contains_key(package))
        .collect();
    while let Some(package) = next.pop() {
        if !found.insert(package.clone()) {
            continue;
        }
        let directory = &members[&package];
        let text = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        next.extend(
            edges(&text, directory, &BUILT, WORKSPACE)
                .into_iter()
                .filter(|package| members.contains_key(package)),
        );
    }
    found
}

/// Whether the manifest of this crate, as `manifest` with its inherited entries read from
/// `workspace`, reaches `config`.
fn reaches_config(manifest: &str, workspace: &str) -> bool {
    reached(manifest, &here(), workspace).contains("config")
}

/// Break: `config.workspace = true` in `[dependencies]` of this crate.
#[test]
fn zone_store_reaches_no_config() {
    let members = members();
    for crate_name in ["config", "state", "zone", "zone-store", "tadoru", "xtask"] {
        assert!(
            members.contains_key(crate_name),
            "the scan found the crates of the workspace: {members:?}"
        );
    }
    let reached = reached(MANIFEST, &here(), WORKSPACE);
    for crate_name in ["zone", "state", "file-io", "tadoru-core", "dns-proto"] {
        assert!(
            reached.contains(crate_name),
            "the scan followed the edges of zone-store: {reached:?}"
        );
    }
    assert!(
        !reached.contains("config"),
        "zone-store reaches the configuration: {reached:?}"
    );
}

/// Break: `zone-store.workspace = true` in `[dev-dependencies]` of `state`.
#[test]
fn state_reaches_no_zone_store() {
    let base = root().join("crates/state");
    let reached = reached(STATE, &base, WORKSPACE);
    assert!(
        reached.contains("sqlite-base"),
        "the scan followed the edges of state: {reached:?}"
    );
    assert!(
        !reached.contains("zone-store"),
        "state reaches zone-store: {reached:?}"
    );
}

/// Each form of an edge to `config` fails the rule: one under `[target.*]`, a rename by
/// `package =` with a path and without one, a path in the dev and the build tables, and an edge
/// through another crate of the workspace. A dependency from outside the workspace passes. Breaks:
/// the `[target.*]` tables left out of the scan; `package =` not read; the crates that zone-store
/// names not followed.
#[test]
fn each_form_of_an_edge_to_config_is_found() {
    let package = "[package]\nname = \"zone-store\"\n";
    let forms = [
        "[target.'cfg(unix)'.dependencies]\nconfig.workspace = true\n",
        "[dependencies]\nsettings = { package = \"config\", path = \"../config\" }\n",
        "[dependencies]\nsettings = { package = \"config\", version = \"0.1\" }\n",
        "[dev-dependencies]\nsettings = { path = \"../config\" }\n",
        "[build-dependencies]\nsettings = { path = \"../config\" }\n",
        "[dependencies]\napi.workspace = true\n",
    ];
    for table in forms {
        let manifest = format!("{package}{table}");
        assert!(reaches_config(&manifest, WORKSPACE), "{manifest}");
    }
    let outside = format!("{package}[dependencies]\nrustix.workspace = true\n");
    assert!(!reaches_config(&outside, WORKSPACE), "{outside}");
}

/// An inherited dependency is read from its entry in `[workspace.dependencies]`: the `package` of
/// a renamed entry, and the package of the manifest that its path reaches from the root, where
/// that is not the last segment of the path. Breaks: the entry of the manifest read in place of
/// the entry of the workspace; the path of the entry read from this crate.
#[test]
fn an_inherited_dependency_is_read_from_its_workspace_entry() {
    let workspace = "[workspace]\nmembers = []\n\n[workspace.dependencies]\n\
                     settings = { package = \"config\", path = \"crates/config\" }\n\
                     base = { path = \"crates/core\" }\n";
    let manifest = "[package]\nname = \"zone-store\"\n\n[dependencies]\n\
                    settings.workspace = true\nbase.workspace = true\n";
    assert!(
        reaches_config(manifest, workspace),
        "a renamed entry of the workspace reaches config"
    );
    let named = edges(manifest, &here(), &ALL, workspace);
    assert!(
        named.contains("config") && named.contains("tadoru-core"),
        "the entries of the workspace gave {named:?}"
    );
}
