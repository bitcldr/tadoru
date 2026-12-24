//! The crates that the query path builds. `pipeline` names the query log by its own crate,
//! `query-log`, so the request path does not build `state`, with the archive, the accounts and
//! their crypto. The test reads the manifests of the workspace and walks the path dependencies of
//! `pipeline`, so a dependency on `state` that comes through another crate fails it too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The crates of the archive, which the query path must not build: its tar stream, its
/// compression and the cipher of its secrets. The hash of a password stays out of this list,
/// because `tadoru-core` holds it for every crate.
const ARCHIVE: [&str; 3] = ["tar", "flate2", "chacha20poly1305"];

/// The tables of dependencies of a manifest: the plain ones and, with `tests`, those of the tests
/// and of the build too, each also under every `[target.*]`.
fn tables(manifest: &toml::Table, tests: bool) -> Vec<&toml::Table> {
    let keys: &[&str] = if tests {
        &["dependencies", "dev-dependencies", "build-dependencies"]
    } else {
        &["dependencies", "build-dependencies"]
    };
    let mut found: Vec<&toml::Table> = keys
        .iter()
        .filter_map(|key| manifest.get(*key)?.as_table())
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            found.extend(keys.iter().filter_map(|key| target.get(*key)?.as_table()));
        }
    }
    found
}

/// Each dependency of `manifest`, as its package name and the path that it names, if any. A
/// dependency with `workspace = true` takes its `package` and its `path` from the entry of the same
/// key in `[workspace.dependencies]` of `workspace`.
fn dependencies(manifest: &str, workspace: &str, tests: bool) -> Vec<(String, Option<String>)> {
    let workspace: toml::Table = workspace.parse().expect("the manifest of the workspace");
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let manifest: toml::Table = manifest.parse().expect("a manifest");
    let mut found = Vec::new();
    for table in tables(&manifest, tests) {
        for (key, value) in table {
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
                .unwrap_or(key)
                .to_owned();
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .map(str::to_owned);
            found.push((package, path));
        }
    }
    found
}

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The crates of the workspace that a build of `pipeline` reaches, by their path dependencies from
/// its plain tables, and the packages that their manifests name. A path is read from the root, as
/// the workspace writes it, or from the directory of the crate that names it.
fn reached() -> (BTreeSet<String>, BTreeSet<String>) {
    let mut crates = BTreeSet::new();
    let mut packages = BTreeSet::new();
    let mut walk = vec![root().join("crates/pipeline")];
    while let Some(directory) = walk.pop() {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        let name = manifest
            .parse::<toml::Table>()
            .unwrap()
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap()
            .to_owned();
        if !crates.insert(name) {
            continue;
        }
        for (package, path) in dependencies(&manifest, WORKSPACE, false) {
            packages.insert(package);
            if let Some(path) = path {
                let next = match root().join(&path).join("Cargo.toml").is_file() {
                    true => root().join(&path),
                    false => directory.join(&path),
                };
                walk.push(next);
            }
        }
    }
    (crates, packages)
}

/// `pipeline` names no `state` in any table of its manifest, those of the tests included. Break:
/// put `state.workspace = true` back in `crates/pipeline/Cargo.toml`, and this fails.
#[test]
fn pipeline_names_no_state() {
    let manifest = std::fs::read_to_string(root().join("crates/pipeline/Cargo.toml")).unwrap();
    let named: Vec<String> = dependencies(&manifest, WORKSPACE, true)
        .into_iter()
        .map(|(package, _)| package)
        .collect();
    assert!(
        named.iter().any(|package| package == "query-log"),
        "{named:?}"
    );
    assert!(!named.iter().any(|package| package == "state"), "{named:?}");
}

/// A build of `pipeline` reaches no `state` through another crate of the workspace, and no
/// manifest that it reaches names a crate of the archive. The walk finds `query-log` and
/// `sqlite-base`, so it reads what it claims to read. Break: give `query-log` a dependency on
/// `state`, and this fails.
#[test]
fn the_query_path_builds_no_state_and_no_archive() {
    let (crates, packages) = reached();
    for expected in ["pipeline", "query-log", "sqlite-base", "resolver", "cache"] {
        assert!(
            crates.contains(expected),
            "{expected} not reached: {crates:?}"
        );
    }
    assert!(!crates.contains("state"), "{crates:?}");
    let archive: Vec<&&str> = ARCHIVE
        .iter()
        .filter(|name| packages.contains(**name))
        .collect();
    assert!(archive.is_empty(), "{archive:?} in {packages:?}");
}

/// The two crates under the query log name no crate above them: no `state`, `config`, `pipeline`
/// or `api`, in any table.
#[test]
fn the_store_crates_under_the_query_path_name_nothing_above_them() {
    for crate_dir in ["crates/query-log", "crates/sqlite-base"] {
        let manifest = std::fs::read_to_string(root().join(crate_dir).join("Cargo.toml")).unwrap();
        let named: Vec<String> = dependencies(&manifest, WORKSPACE, true)
            .into_iter()
            .map(|(package, _)| package)
            .collect();
        for above in ["state", "config", "pipeline", "api"] {
            assert!(
                !named.iter().any(|package| package == above),
                "{crate_dir} names {above}"
            );
        }
    }
}

/// A dependency on `state` is found in each form that a manifest can hide it in: a table, a new
/// name, a target, a table of tests, a path, and a rename that only the workspace holds. A
/// manifest that names other crates is not.
#[test]
fn a_hidden_dependency_on_state_is_found() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     state = { path = \"crates/state\" }\n\
                     stores = { package = \"state\", path = \"crates/state\" }\n\
                     cache = { path = \"crates/cache\" }\n";
    let names_state = |manifest: &str| {
        dependencies(manifest, workspace, true)
            .iter()
            .any(|(package, path)| {
                package == "state"
                    || path
                        .as_deref()
                        .is_some_and(|path| path.trim_end_matches('/').ends_with("state"))
            })
    };
    for hidden in [
        "[dependencies]\nstate.workspace = true\n",
        "[dependencies.state]\nworkspace = true\n",
        "[dependencies]\nstore = { package = \"state\", path = \"../state\" }\n",
        "[target.'cfg(unix)'.dependencies]\nstate.workspace = true\n",
        "[dev-dependencies]\nstate = { workspace = true, features = [\"test-support\"] }\n",
        "[dependencies]\nbase = { path = \"../state\" }\n",
        "[dependencies]\nstores.workspace = true\n",
    ] {
        assert!(names_state(hidden), "{hidden}");
    }
    assert!(!names_state(
        "[dependencies]\ncache.workspace = true\nquery-log.workspace = true\n"
    ));
}

/// The race of a forwarded question leaves the loop over its candidates to `pick_in_race`: it
/// awaits that call, and polls neither the race nor a judgement itself. So the order between the
/// two stays in one place. Break: take the next candidate of the race in `race_forward`.
#[test]
fn a_forward_race_leaves_the_loop_to_the_picker() {
    const FORWARD: &str = include_str!("../src/forward.rs");
    let (_, after) = FORWARD
        .split_once("    async fn race_forward(")
        .expect("the race of a forward");
    let (body, _) = after.split_once("\n    }\n").expect("the end of the race");
    let body: String = body.split_whitespace().collect();
    assert!(body.contains("pick_in_race(&mutrace,&context).await"));
    for own in ["select!", ".next()"] {
        assert!(!body.contains(own), "{own}");
    }
}
