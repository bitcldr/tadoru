//! The edges of the `tasks` crate. Only the binary and `front` name it, and it names neither, so no
//! crate under them can reach it and no cycle can form. It names none of the crates of the
//! listeners, ACME, the sources of the blocklists, the outbound routes, HTTP/3, the console files
//! and `front`, and it names `api` in its `[dev-dependencies]` alone, so a build of it builds
//! neither the listeners, ACME nor the API. The
//! test reads the manifests of the workspace, in each table and under each `[target.*]`, and
//! resolves a rename by `package =`, a path and an entry of `[workspace.dependencies]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The crates that `tasks` names in no table.
const REFUSED: [&str; 7] = [
    "server",
    "acme",
    "blocklist-sources",
    "outbound",
    "http3-quic",
    "console-files",
    "front",
];

/// The crate that `tasks` names in `[dev-dependencies]` alone.
const DEV_ONLY: &str = "api";

/// The table of a manifest that names a dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Table {
    Normal,
    Dev,
    Build,
}

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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
    let found = std::fs::read_to_string(base.join(path).join("Cargo.toml"))
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|table| Some(table.get("package")?.get("name")?.as_str()?.to_owned()));
    found.unwrap_or_else(|| {
        let last = path.trim_end_matches('/').rsplit('/').next();
        last.unwrap_or(key).to_owned()
    })
}

/// Each dependency of `manifest`, a member of the root workspace. See [`edges_in`].
fn edges(manifest: &str, workspace: &str, base: &Path) -> Vec<(Table, String)> {
    edges_in(manifest, workspace, base, &root())
}

/// Each dependency of `manifest`, as the table that holds it and its package name. A dependency
/// with `workspace = true` takes its `package` and its `path` from the entry of the same key in
/// `[workspace.dependencies]` of `workspace`, whose paths are read from `workspace_base`. A path
/// of the manifest itself is read from `base`.
fn edges_in(
    manifest: &str,
    workspace: &str,
    base: &Path,
    workspace_base: &Path,
) -> Vec<(Table, String)> {
    let workspace: toml::Table = workspace.parse().expect("the manifest of the workspace");
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let manifest: toml::Table = manifest.parse().expect("a manifest");
    let kinds = [
        ("dependencies", Table::Normal),
        ("dev-dependencies", Table::Dev),
        ("build-dependencies", Table::Build),
    ];
    let mut tables: Vec<(Table, &toml::Table)> = Vec::new();
    let mut scopes = vec![&manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values().filter_map(toml::Value::as_table));
    }
    for scope in scopes {
        for (key, kind) in kinds {
            if let Some(table) = scope.get(key).and_then(toml::Value::as_table) {
                tables.push((kind, table));
            }
        }
    }
    let mut found = Vec::new();
    for (kind, table) in tables {
        for (key, value) in table {
            let from_workspace = value
                .get("workspace")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let package = match (from_workspace, inherited.get(key)) {
                (true, Some(entry)) => package_of(key, entry, workspace_base),
                _ => package_of(key, value, base),
            };
            found.push((kind, package));
        }
    }
    found
}

/// What a manifest of `tasks` does wrong: each edge to a refused crate, and `api` in a table but
/// the dev one.
fn refusals(manifest: &str, workspace: &str, base: &Path) -> Vec<String> {
    let mut bad = Vec::new();
    for (table, package) in edges(manifest, workspace, base) {
        if REFUSED.contains(&package.as_str()) {
            bad.push(format!("names {package} in {table:?}"));
        }
        if package == DEV_ONLY && table != Table::Dev {
            bad.push(format!("names {package} in {table:?}"));
        }
    }
    bad
}

/// Whether a manifest names `tasks` in any table.
fn names_tasks(manifest: &str, workspace: &str, base: &Path) -> bool {
    edges(manifest, workspace, base)
        .iter()
        .any(|(_, package)| package == "tasks")
}

/// The manifests of the workspace: each crate of `crates/`, the binary and `xtask`, as the
/// directory that holds each.
fn members() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    found.push(root().join("tadoru"));
    found.push(root().join("xtask"));
    found
}

/// Whether a fuzz workspace names `tasks`. A fuzz workspace is a workspace of its own, so its
/// entries inherit from its own `[workspace.dependencies]`, with paths read from its folder.
fn fuzz_names_tasks(manifest: &str, directory: &Path) -> bool {
    edges_in(manifest, manifest, directory, directory)
        .iter()
        .any(|(_, package)| package == "tasks")
}

/// The fuzz workspaces of the repository: each `crates/*/fuzz` and `tadoru/fuzz` with a manifest.
fn fuzz_workspaces() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("fuzz"))
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    let binary = root().join("tadoru/fuzz");
    if binary.join("Cargo.toml").is_file() {
        found.push(binary);
    }
    found
}

/// The globs of `members` of the workspace are the ones that [`members`] walks.
#[test]
fn the_walk_reads_the_members_of_the_workspace() {
    let workspace: toml::Table = WORKSPACE.parse().unwrap();
    let globs: Vec<&str> = workspace["workspace"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    assert_eq!(globs, ["crates/*", "tadoru", "xtask"]);
}

/// The manifest of `tasks` names none of the refused crates, and `api` in `[dev-dependencies]`
/// alone. Break: add `server.workspace = true` to `[dependencies]` of `crates/tasks/Cargo.toml`,
/// or move `api` out of `[dev-dependencies]`, and this fails.
#[test]
fn tasks_names_no_listener_acme_or_api_in_a_build() {
    let directory = root().join("crates/tasks");
    let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
    let bad = refusals(&manifest, WORKSPACE, &directory);
    assert!(bad.is_empty(), "{bad:?}");
}

/// Only `tadoru` and `front` name `tasks`, and no fuzz workspace does. The binary names it in
/// `[dependencies]` and in `[dev-dependencies]`, and `front` in those two tables alone. The walk
/// finds the other crates, so it reads what it claims to read. Break: add
/// `tasks.workspace = true` to the manifest of `crates/pipeline`, or to the
/// `[build-dependencies]` of `crates/front`, and this fails.
#[test]
fn only_the_binary_and_front_name_tasks() {
    let mut read = 0;
    for directory in members() {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        let name = manifest
            .parse::<toml::Table>()
            .unwrap()
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap()
            .to_owned();
        read += 1;
        if name == "tasks" {
            continue;
        }
        let tables: Vec<Table> = edges(&manifest, WORKSPACE, &directory)
            .into_iter()
            .filter(|(_, package)| package == "tasks")
            .map(|(table, _)| table)
            .collect();
        if name == "front" {
            // `front` names `tasks` once a module of it calls a helper of `tasks`, and then in the
            // normal and the dev table alone.
            assert!(
                tables
                    .iter()
                    .all(|table| matches!(table, Table::Normal | Table::Dev)),
                "front names tasks in {tables:?}"
            );
            continue;
        }
        let named = names_tasks(&manifest, WORKSPACE, &directory);
        assert_eq!(
            named,
            name == "tadoru",
            "{name} {}",
            if named {
                "names tasks"
            } else {
                "does not name tasks"
            }
        );
        if name == "tadoru" {
            assert_eq!(tables, [Table::Normal, Table::Dev]);
        }
    }
    assert!(read > 15, "read {read} manifests, so the walk is wrong");
    let fuzz = fuzz_workspaces();
    assert!(fuzz.len() > 10, "read {} fuzz workspaces", fuzz.len());
    for directory in fuzz {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        assert!(
            !fuzz_names_tasks(&manifest, &directory),
            "{} names tasks",
            directory.display()
        );
    }
}

/// Each refused edge fails, in each of eight forms that a manifest can hide it in: a plain table,
/// a table of its own, a `package =` rename, a target with a path, the dev table, the build table,
/// a path rename, and a target dev table. One more case, for `http3-quic`, is a rename that only
/// the workspace holds. A manifest that names the allowed crates passes.
#[test]
fn each_refused_edge_of_tasks_fails_in_each_form() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     tadoru-core = { path = \"crates/core\" }\n\
                     http = { package = \"http3-quic\", path = \"crates/http3-quic\" }\n\
                     api = { path = \"crates/api\" }\n";
    let nowhere = Path::new("/nonexistent");
    for crate_name in REFUSED {
        for template in [
            "[dependencies]\nX.workspace = true\n",
            "[dependencies.X]\nworkspace = true\n",
            "[dependencies]\nrenamed = { package = \"X\", version = \"1\" }\n",
            "[target.'cfg(unix)'.dependencies]\nX = { path = \"../X\" }\n",
            "[dev-dependencies]\nX = { workspace = true, features = [\"test-support\"] }\n",
            "[build-dependencies]\nX = \"1\"\n",
            "[dependencies]\nrenamed = { path = \"../X\" }\n",
            "[target.'cfg(unix)'.dev-dependencies]\nX = \"1\"\n",
        ] {
            let manifest = template.replace('X', crate_name);
            let bad = refusals(&manifest, workspace, nowhere);
            assert!(!bad.is_empty(), "{manifest}");
        }
    }
    let inherited = "[dependencies]\nhttp.workspace = true\n";
    assert!(!refusals(inherited, workspace, nowhere).is_empty());
    for template in [
        "[dependencies]\napi.workspace = true\n",
        "[dependencies.api]\nworkspace = true\n",
        "[build-dependencies]\napi.workspace = true\n",
        "[target.'cfg(unix)'.dependencies]\napi = { path = \"../api\" }\n",
        "[dependencies]\nrenamed = { package = \"api\", version = \"1\" }\n",
    ] {
        assert!(
            !refusals(template, workspace, nowhere).is_empty(),
            "{template}"
        );
    }
    for allowed in [
        "[dev-dependencies]\napi = { workspace = true, features = [\"test-support\"] }\n",
        "[target.'cfg(unix)'.dev-dependencies]\napi.workspace = true\n",
        "[dependencies]\ntadoru-core.workspace = true\ntokio = \"1\"\n[dev-dependencies]\napi.workspace = true\n",
    ] {
        assert!(
            refusals(allowed, workspace, nowhere).is_empty(),
            "{allowed}"
        );
    }
}

/// A dependency on `tasks` is found in each form, so a crate under the binary cannot name it
/// without failing. A manifest that names other crates is not.
#[test]
fn a_hidden_dependency_on_tasks_is_found() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     tasks = { path = \"crates/tasks\" }\n\
                     jobs = { package = \"tasks\", path = \"crates/tasks\" }\n\
                     cache = { path = \"crates/cache\" }\n";
    let nowhere = Path::new("/nonexistent");
    for hidden in [
        "[dependencies]\ntasks.workspace = true\n",
        "[dependencies.tasks]\nworkspace = true\n",
        "[dependencies]\nwork = { package = \"tasks\", path = \"../tasks\" }\n",
        "[target.'cfg(unix)'.dependencies]\ntasks.workspace = true\n",
        "[dev-dependencies]\ntasks = { workspace = true, features = [\"test-support\"] }\n",
        "[build-dependencies]\ntasks.workspace = true\n",
        "[dependencies]\nbase = { path = \"../tasks\" }\n",
        "[dependencies]\njobs.workspace = true\n",
    ] {
        assert!(names_tasks(hidden, workspace, nowhere), "{hidden}");
    }
    assert!(!names_tasks(
        "[dependencies]\ncache.workspace = true\ntokio = \"1\"\n",
        workspace,
        nowhere
    ));
}

/// A fuzz workspace that names `tasks` through a rename of its own `[workspace.dependencies]` is
/// found, and one that names other crates is not.
#[test]
fn a_fuzz_workspace_that_names_tasks_is_found() {
    let directory = Path::new("/nonexistent/fuzz");
    let renamed = "[package]\nname = \"x-fuzz\"\n[workspace]\n[workspace.dependencies]\n\
                   jobs = { package = \"tasks\", path = \"../../crates/tasks\" }\n\
                   [dependencies]\njobs.workspace = true\n";
    assert!(fuzz_names_tasks(renamed, directory));
    let other = "[package]\nname = \"x-fuzz\"\n[workspace]\n[workspace.dependencies]\n\
                 core = { package = \"tadoru-core\", path = \"../../core\" }\n\
                 [dependencies]\ncore.workspace = true\n";
    assert!(!fuzz_names_tasks(other, directory));
}
