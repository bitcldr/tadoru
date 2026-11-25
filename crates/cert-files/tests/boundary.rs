//! `cert-files` is a leaf: it depends on no crate of the workspace, so a crate that only reads the
//! trust store of the machine does not build the configuration and the stores for it. The test reads the manifest in each table and under each
//! `[target.*]`, and resolves a rename by `package =`, a path and an entry of
//! `[workspace.dependencies]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The manifest of this crate.
const MANIFEST: &str = include_str!("../Cargo.toml");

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

/// The package of each dependency of `manifest`, in `[dependencies]`, `[dev-dependencies]` and
/// `[build-dependencies]`, at the top and under each `[target.*]`. A dependency with
/// `workspace = true` takes its `package` and its `path` from the entry of the same key in
/// `[workspace.dependencies]`, whose paths are read from the root. A path of the manifest itself
/// is read from `base`.
fn edges(manifest: &str, base: &Path) -> BTreeSet<String> {
    let workspace: toml::Table = WORKSPACE.parse().expect("the manifest of the workspace");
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
        for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(table) = scope.get(kind).and_then(toml::Value::as_table) else {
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

/// The packages of the workspace: each crate of `crates/`, the binary and `xtask`.
fn members() -> BTreeSet<String> {
    let mut directories: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    directories.push(root().join("tadoru"));
    directories.push(root().join("xtask"));
    directories
        .iter()
        .filter_map(|path| package_in(path))
        .collect()
}

/// The crates of the workspace that `manifest` names.
fn reached(manifest: &str) -> Vec<String> {
    let members = members();
    edges(manifest, &here())
        .into_iter()
        .filter(|package| members.contains(package))
        .collect()
}

/// Break: `file-io.workspace = true` in `[dependencies]` of this crate.
#[test]
fn cert_files_names_no_crate_of_the_workspace() {
    let members = members();
    for crate_name in [
        "config",
        "cert-files",
        "file-io",
        "tadoru-core",
        "tadoru",
        "xtask",
    ] {
        assert!(
            members.contains(crate_name),
            "the scan found the crates of the workspace: {members:?}"
        );
    }
    let own = edges(MANIFEST, &here());
    assert!(
        own.contains("rustls-pki-types"),
        "the scan found the dependencies: {own:?}"
    );
    let reached = reached(MANIFEST);
    assert!(
        reached.is_empty(),
        "cert-files names crates of the workspace: {reached:?}"
    );
}

/// Each form of an edge to the workspace fails the rule: one under `[target.*]`, a rename by
/// `package =` with a path and without one, a path under another key, and a path to the binary or
/// to `xtask`. A dependency from outside the workspace passes. Breaks: the `[target.*]` tables left
/// out of the scan; `package =` not read; a path read by its last segment alone.
#[test]
fn each_form_of_an_edge_to_the_workspace_is_found() {
    let package = "[package]\nname = \"cert-files\"\n";
    let forms = [
        (
            "[target.'cfg(unix)'.dependencies]\nconfig.workspace = true\n",
            "config",
        ),
        (
            "[dependencies]\ncfg = { package = \"config\", path = \"../config\" }\n",
            "config",
        ),
        (
            "[dependencies]\ncfg = { package = \"config\", version = \"0.1\" }\n",
            "config",
        ),
        (
            "[dependencies]\nbase = { path = \"../core\" }\n",
            "tadoru-core",
        ),
        (
            "[dev-dependencies]\nbinary = { path = \"../../tadoru\" }\n",
            "tadoru",
        ),
        (
            "[build-dependencies]\ntool = { path = \"../../xtask\" }\n",
            "xtask",
        ),
    ];
    for (table, crate_name) in forms {
        let manifest = format!("{package}{table}");
        assert_eq!(reached(&manifest), [crate_name], "{manifest}");
    }
    let outside = format!("{package}[dependencies]\nrustix.workspace = true\n");
    assert_eq!(reached(&outside), Vec::<String>::new());
}
