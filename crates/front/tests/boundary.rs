//! The edges of the `front` crate. Only the binary can name it, so no crate under the binary can
//! reach it and no cycle can form. It can name `tasks`, in `[dependencies]` and `[dev-dependencies]`
//! alone, and none of the crates of the commands, the log, the exporter and the zones outside
//! `[dev-dependencies]`. No table that a shipped build reads turns on its feature `test-support`,
//! whose fixtures only tests use. The test reads the manifests of the workspace, in each table and
//! under each `[target.*]`, and resolves a rename by `package =`, a path and an entry of
//! `[workspace.dependencies]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The manifest of the workspace, whose `[workspace.dependencies]` an inherited dependency reads.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

/// The crates that `front` names in no table but `[dev-dependencies]`.
const REFUSED: [&str; 7] = [
    "clap",
    "toml_edit",
    "tracing-subscriber",
    "metrics-exporter-prometheus",
    "zone-store",
    "file-io",
    "blocklist",
];

/// The table of a manifest that names a dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Table {
    Normal,
    Dev,
    Build,
}

/// One dependency of a manifest: its table, its package and the features that it turns on.
#[derive(Debug)]
struct Edge {
    table: Table,
    package: String,
    features: Vec<String>,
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

/// The features that a dependency entry turns on, from its own `features` and from the entry of
/// `[workspace.dependencies]` that it inherits.
fn features_of(entry: &toml::Value, inherited: Option<&toml::Value>) -> Vec<String> {
    let mut features = Vec::new();
    for source in [Some(entry), inherited].into_iter().flatten() {
        if let Some(list) = source.get("features").and_then(toml::Value::as_array) {
            features.extend(
                list.iter()
                    .filter_map(toml::Value::as_str)
                    .map(String::from),
            );
        }
    }
    features
}

/// Each dependency of `manifest`. A dependency with `workspace = true` takes its `package` and its
/// `path` from the entry of the same key in `[workspace.dependencies]` of `workspace`, whose paths
/// are read from the root. A path of the manifest itself is read from `base`.
fn edges(manifest: &str, workspace: &str, base: &Path) -> Vec<Edge> {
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
    for (table, entries) in tables {
        for (key, value) in entries {
            let from_workspace = value
                .get("workspace")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let (package, features) = match (from_workspace, inherited.get(key)) {
                (true, Some(entry)) => (
                    package_of(key, entry, &root()),
                    features_of(value, Some(entry)),
                ),
                _ => (package_of(key, value, base), features_of(value, None)),
            };
            found.push(Edge {
                table,
                package,
                features,
            });
        }
    }
    found
}

/// What the manifest of `front` does wrong: each refused crate outside the dev table, and `tasks`
/// in a table but the normal and the dev one.
fn refusals(manifest: &str, workspace: &str, base: &Path) -> Vec<String> {
    let mut bad = Vec::new();
    for edge in edges(manifest, workspace, base) {
        if REFUSED.contains(&edge.package.as_str()) && edge.table != Table::Dev {
            bad.push(format!("names {} in {:?}", edge.package, edge.table));
        }
        if edge.package == "tasks" && edge.table == Table::Build {
            bad.push(String::from("names tasks in Build"));
        }
    }
    bad
}

/// The tables of a manifest that name `front`.
fn tables_of_front(manifest: &str, workspace: &str, base: &Path) -> Vec<Table> {
    edges(manifest, workspace, base)
        .into_iter()
        .filter(|edge| edge.package == "front")
        .map(|edge| edge.table)
        .collect()
}

/// Where a manifest turns on `test-support` of `front` for a build that ships: an entry of a normal
/// or a build table with the feature, or a feature of the crate itself that names it.
fn ships_the_fixtures(manifest: &str, workspace: &str, base: &Path) -> Vec<String> {
    let mut found: Vec<String> = edges(manifest, workspace, base)
        .into_iter()
        .filter(|edge| edge.package == "front" && edge.table != Table::Dev)
        .filter(|edge| {
            edge.features
                .iter()
                .any(|feature| feature == "test-support")
        })
        .map(|edge| format!("turns on test-support of front in {:?}", edge.table))
        .collect();
    let table: toml::Table = manifest.parse().expect("a manifest");
    if let Some(features) = table.get("features").and_then(toml::Value::as_table) {
        for (name, list) in features {
            let names = list.as_array().into_iter().flatten();
            for value in names.filter_map(toml::Value::as_str) {
                if value == "front/test-support" || value == "front?/test-support" {
                    found.push(format!("its feature {name} turns on {value}"));
                }
            }
        }
    }
    found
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

/// The manifest of `front` names none of the refused crates outside the dev table, and `tasks` in
/// no build table. Break: add `clap.workspace = true` to `[dependencies]` of
/// `crates/front/Cargo.toml`, or `tasks` to its `[build-dependencies]`, and this fails.
#[test]
fn front_names_none_of_the_refused_crates() {
    let directory = root().join("crates/front");
    let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
    let bad = refusals(&manifest, WORKSPACE, &directory);
    assert!(bad.is_empty(), "{bad:?}");
}

/// Only `tadoru` can name `front`, and only in `[dependencies]` and `[dev-dependencies]`. The walk
/// finds the other crates, so it reads what it claims to read. Break: add `front.workspace = true`
/// to the manifest of `crates/tasks`, or to the `[build-dependencies]` of `tadoru`, and this fails.
#[test]
fn only_the_binary_names_front() {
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
        if name == "front" {
            continue;
        }
        let tables = tables_of_front(&manifest, WORKSPACE, &directory);
        match name.as_str() {
            "tadoru" => assert!(
                tables
                    .iter()
                    .all(|table| matches!(table, Table::Normal | Table::Dev)),
                "tadoru names front in {tables:?}"
            ),
            _ => assert!(tables.is_empty(), "{name} names front in {tables:?}"),
        }
    }
    assert!(read > 15, "read {read} manifests, so the walk is wrong");
}

/// No manifest turns on `test-support` of `front` outside a dev table, so the fixtures are only in
/// a build of tests. Break: name `front` with `features = ["test-support"]` in `[dependencies]` of
/// `tadoru/Cargo.toml`, and this fails.
#[test]
fn no_build_that_ships_turns_on_the_fixtures_of_front() {
    let mut found = Vec::new();
    for directory in members() {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        for problem in ships_the_fixtures(&manifest, WORKSPACE, &directory) {
            found.push(format!("{}: {problem}", directory.display()));
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

/// Each refused edge fails in each form that a manifest can hide it in: a plain table, a table of
/// its own, a `package =` rename, a target with a path, the build table and a path rename. In the
/// dev table it passes. `tasks` in the build table fails, and in the normal or the dev table passes.
#[test]
fn each_refused_edge_of_front_fails_in_each_form() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     tasks = { path = \"crates/tasks\" }\n\
                     log = { package = \"tracing-subscriber\", version = \"0.3\" }\n";
    let nowhere = Path::new("/nonexistent");
    let tasks =
        "[dependencies]\ntasks.workspace = true\n[dev-dependencies]\ntasks.workspace = true\n";
    for crate_name in REFUSED {
        for template in [
            "[dependencies]\nX.workspace = true\n",
            "[dependencies.X]\nworkspace = true\n",
            "[dependencies]\nrenamed = { package = \"X\", version = \"1\" }\n",
            "[target.'cfg(unix)'.dependencies]\nX = { path = \"../X\" }\n",
            "[build-dependencies]\nX = \"1\"\n",
            "[dependencies]\nrenamed = { path = \"../X\" }\n",
        ] {
            let manifest = template.replace('X', crate_name);
            let bad = refusals(&manifest, workspace, nowhere);
            assert!(!bad.is_empty(), "{manifest}");
        }
        let dev = format!("[target.'cfg(unix)'.dev-dependencies]\n{crate_name} = \"1\"\n");
        assert!(refusals(&dev, workspace, nowhere).is_empty(), "{dev}");
    }
    let inherited = "[build-dependencies]\nlog.workspace = true\n";
    assert!(!refusals(inherited, workspace, nowhere).is_empty());
    for wrong in [
        "[build-dependencies]\ntasks.workspace = true\n",
        "[target.'cfg(unix)'.build-dependencies]\ntasks = { path = \"../tasks\" }\n",
    ] {
        assert!(!refusals(wrong, workspace, nowhere).is_empty(), "{wrong}");
    }
    for right in [
        tasks,
        "[dependencies]\ntasks.workspace = true\n",
        "[dev-dependencies]\ntasks.workspace = true\n",
        "[dependencies]\ntokio = \"1\"\n",
    ] {
        assert!(refusals(right, workspace, nowhere).is_empty(), "{right}");
    }
}

/// A dependency on `front` is found in each form, and the fixtures that a shipped build would turn
/// on are found too: in a normal or a build table, through the entry of the workspace, and through
/// a feature of the crate. The dev table may turn them on.
#[test]
fn a_hidden_edge_to_front_or_its_fixtures_is_found() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     front = { path = \"crates/front\" }\n\
                     edge = { package = \"front\", path = \"crates/front\" }\n\
                     fixtures = { package = \"front\", path = \"crates/front\", features = [\"test-support\"] }\n";
    let nowhere = Path::new("/nonexistent");
    for hidden in [
        "[dependencies]\nfront.workspace = true\n",
        "[dependencies.front]\nworkspace = true\n",
        "[dependencies]\nlisteners = { package = \"front\", path = \"../front\" }\n",
        "[target.'cfg(unix)'.dependencies]\nfront.workspace = true\n",
        "[build-dependencies]\nfront.workspace = true\n",
        "[dependencies]\nbase = { path = \"../front\" }\n",
        "[dependencies]\nedge.workspace = true\n",
    ] {
        assert!(
            !tables_of_front(hidden, workspace, nowhere).is_empty(),
            "{hidden}"
        );
    }
    for shipped in [
        "[dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[target.'cfg(unix)'.dependencies]\nfront = { path = \"../front\", features = [\"test-support\"] }\n",
        "[build-dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[dependencies]\nfixtures.workspace = true\n",
        "[dependencies]\nfront.workspace = true\n[features]\nall = [\"front/test-support\"]\n",
        "[dependencies]\nfront = { workspace = true, optional = true }\n[features]\nall = [\"front?/test-support\"]\n",
    ] {
        assert!(
            !ships_the_fixtures(shipped, workspace, nowhere).is_empty(),
            "{shipped}"
        );
    }
    for allowed in [
        "[dependencies]\nfront.workspace = true\n[dev-dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[target.'cfg(unix)'.dev-dependencies]\nfixtures.workspace = true\n",
        "[dependencies]\nfront.workspace = true\n[features]\nconsole = [\"front/console\"]\n",
    ] {
        assert!(
            ships_the_fixtures(allowed, workspace, nowhere).is_empty(),
            "{allowed}"
        );
    }
}
