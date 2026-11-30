//! The edges of the `front` crate. Only the binary names it, so no crate under the binary can
//! reach it and no cycle can form. It names `tasks` in exactly `[dependencies]` and
//! `[dev-dependencies]`, and none of the crates of the commands, the log, the exporter and
//! the zones outside `[dev-dependencies]`. No table that a shipped build reads turns on its feature
//! `test-support`, whose fixtures only tests use: not by the feature itself, not by another feature
//! of `front` that reaches it, and not by the default features. The same holds for `test-support`
//! of `tasks` on an edge from `front`. The test reads every manifest of the workspace and of each
//! fuzz workspace, in each table and under each `[target.*]`, and resolves a rename by
//! `package =`, a path and an entry of `[workspace.dependencies]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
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

/// One dependency of a manifest: its table, its key, its package, the features that it turns on,
/// and whether it turns on the default features.
#[derive(Debug)]
struct Edge {
    table: Table,
    key: String,
    package: String,
    features: Vec<String>,
    default: bool,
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

/// Whether a dependency entry turns on the default features: unless it or the entry of
/// `[workspace.dependencies]` that it inherits says `default-features = false`.
fn default_of(entry: &toml::Value, inherited: Option<&toml::Value>) -> bool {
    [Some(entry), inherited]
        .into_iter()
        .flatten()
        .all(|source| {
            source
                .get("default-features")
                .and_then(toml::Value::as_bool)
                .unwrap_or(true)
        })
}

/// Each dependency of `manifest`, a member of the root workspace. See [`edges_in`].
fn edges(manifest: &str, workspace: &str, base: &Path) -> Vec<Edge> {
    edges_in(manifest, workspace, base, &root())
}

/// Each dependency of `manifest`. A dependency with `workspace = true` takes its `package` and its
/// `path` from the entry of the same key in `[workspace.dependencies]` of `workspace`, whose paths
/// are read from `workspace_base`. A path of the manifest itself is read from `base`.
fn edges_in(manifest: &str, workspace: &str, base: &Path, workspace_base: &Path) -> Vec<Edge> {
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
            let (package, features, default) = match (from_workspace, inherited.get(key)) {
                (true, Some(entry)) => (
                    package_of(key, entry, workspace_base),
                    features_of(value, Some(entry)),
                    default_of(value, Some(entry)),
                ),
                _ => (
                    package_of(key, value, base),
                    features_of(value, None),
                    default_of(value, None),
                ),
            };
            found.push(Edge {
                table,
                key: key.clone(),
                package,
                features,
                default,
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

/// The features of a manifest, each with what it turns on.
fn features(manifest: &str) -> BTreeMap<String, Vec<String>> {
    let table: toml::Table = manifest.parse().expect("a manifest");
    let mut found = BTreeMap::new();
    if let Some(features) = table.get("features").and_then(toml::Value::as_table) {
        for (name, list) in features {
            let values = list.as_array().into_iter().flatten();
            let values = values.filter_map(toml::Value::as_str).map(String::from);
            found.insert(name.clone(), values.collect());
        }
    }
    found
}

/// Every value that the feature `start` turns on, through the other features of its own crate.
fn closure(own: &BTreeMap<String, Vec<String>>, start: &str) -> Vec<String> {
    let mut seen = vec![start.to_owned()];
    let mut next = vec![start.to_owned()];
    while let Some(name) = next.pop() {
        for value in own.get(&name).into_iter().flatten() {
            if !seen.contains(value) {
                seen.push(value.clone());
                if own.contains_key(value) {
                    next.push(value.clone());
                }
            }
        }
    }
    seen
}

/// Whether turning on `feature` of a crate whose features are `of_crate` turns on its
/// `test-support`.
fn reaches_the_fixtures(of_crate: &BTreeMap<String, Vec<String>>, feature: &str) -> bool {
    closure(of_crate, feature)
        .iter()
        .any(|value| value == "test-support")
}

/// The feature that `value` turns on in the dependency of one of `keys`, as `key/feature` or
/// `key?/feature`.
fn feature_through<'a>(keys: &[String], value: &'a str) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        let rest = value.strip_prefix(key.as_str())?;
        rest.strip_prefix('/').or_else(|| rest.strip_prefix("?/"))
    })
}

/// What the features of `front` itself do wrong, where the features of `tasks` are `of_tasks`: a
/// feature but `test-support`, the default ones included, that turns on `test-support` of `front`,
/// or a feature of `tasks` that reaches its `test-support`, through a key that names `tasks`.
fn own_feature_refusals(
    manifest: &str,
    workspace: &str,
    base: &Path,
    of_tasks: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let own = features(manifest);
    let tasks_keys: Vec<String> = edges(manifest, workspace, base)
        .into_iter()
        .filter(|edge| edge.package == "tasks" && edge.table != Table::Dev)
        .map(|edge| edge.key)
        .collect();
    let mut bad = Vec::new();
    for name in own.keys().filter(|name| *name != "test-support") {
        let reached = closure(&own, name);
        if reached.iter().any(|value| value == "test-support") {
            bad.push(format!("its feature {name} turns on test-support"));
        }
        for value in &reached {
            let feature = feature_through(&tasks_keys, value);
            if feature.is_some_and(|feature| reaches_the_fixtures(of_tasks, feature)) {
                bad.push(format!(
                    "its feature {name} turns on {value}, and so test-support of tasks"
                ));
            }
        }
    }
    bad
}

/// Where a manifest turns on `test-support` of `front` for a build that ships, where the features
/// of `front` are `of_front`: an entry of a normal or a build table whose features or default
/// features reach it, or a feature of the crate that names such a feature through a key of
/// `front`.
fn ships_the_fixtures(
    manifest: &str,
    workspace: &str,
    base: &Path,
    of_front: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut keys = Vec::new();
    for edge in edges(manifest, workspace, base) {
        if edge.package != "front" || edge.table == Table::Dev {
            continue;
        }
        keys.push(edge.key.clone());
        let mut turned = edge.features.clone();
        if edge.default {
            turned.push(String::from("default"));
        }
        for feature in turned {
            if reaches_the_fixtures(of_front, &feature) {
                found.push(format!(
                    "turns on {feature} of front, and so test-support, in {:?}",
                    edge.table
                ));
            }
        }
    }
    for (name, values) in features(manifest) {
        for value in values {
            let named = feature_through(&keys, &value);
            if named.is_some_and(|feature| reaches_the_fixtures(of_front, feature)) {
                found.push(format!(
                    "its feature {name} turns on {value}, and so test-support of front"
                ));
            }
        }
    }
    found
}

/// What the edges from `front` to `tasks` do wrong, where the features of `tasks` are `of_tasks`:
/// an edge outside the dev table whose features, its own and those of the entry of the workspace
/// that it inherits, or whose default features unless it turns them off, reach `test-support` of
/// `tasks`.
fn tasks_fixture_refusals(
    manifest: &str,
    workspace: &str,
    base: &Path,
    of_tasks: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut bad = Vec::new();
    for edge in edges(manifest, workspace, base) {
        if edge.package != "tasks" || edge.table == Table::Dev {
            continue;
        }
        let mut turned = edge.features.clone();
        if edge.default {
            turned.push(String::from("default"));
        }
        for feature in turned {
            if reaches_the_fixtures(of_tasks, &feature) {
                bad.push(format!(
                    "turns on {feature} of tasks, and so test-support, in {:?}",
                    edge.table
                ));
            }
        }
    }
    bad
}

/// The fixed walk of [`members`] covers the members of the workspace: its `members` are these
/// globs and no others.
const MEMBERS: [&str; 3] = ["crates/*", "tadoru", "xtask"];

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

/// The fuzz workspaces of the repository: each `crates/*/fuzz` with a manifest.
fn fuzz_workspaces() -> Vec<PathBuf> {
    std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("fuzz"))
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect()
}

/// The features of `front`, from its manifest.
fn features_of_front() -> BTreeMap<String, Vec<String>> {
    features(&std::fs::read_to_string(root().join("crates/front/Cargo.toml")).unwrap())
}

/// The features of `tasks`, from its manifest.
fn features_of_tasks() -> BTreeMap<String, Vec<String>> {
    features(&std::fs::read_to_string(root().join("crates/tasks/Cargo.toml")).unwrap())
}

/// The tables of a fuzz workspace that name `front`. A fuzz workspace is a workspace of its own,
/// so its entries inherit from its own `[workspace.dependencies]`, with paths read from its folder.
fn fuzz_tables_of_front(manifest: &str, directory: &Path) -> Vec<Table> {
    edges_in(manifest, manifest, directory, directory)
        .into_iter()
        .filter(|edge| edge.package == "front")
        .map(|edge| edge.table)
        .collect()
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
    assert_eq!(globs, MEMBERS);
}

/// The manifest of `front` names none of the refused crates outside the dev table, and `tasks` in
/// exactly the normal and the dev table. No feature of it but `test-support` turns on
/// `test-support`, of `front` or of `tasks`, and no edge to `tasks` outside the dev table turns on
/// the fixtures of `tasks`. Break: add `clap.workspace = true` to `[dependencies]` of
/// `crates/front/Cargo.toml`, `tasks` to its `[build-dependencies]`, drop `tasks` from its
/// `[dependencies]`, or add `default = ["test-support"]` to its features, and this fails.
#[test]
fn front_names_none_of_the_refused_crates() {
    let directory = root().join("crates/front");
    let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
    let tasks: Vec<Table> = edges(&manifest, WORKSPACE, &directory)
        .into_iter()
        .filter(|edge| edge.package == "tasks")
        .map(|edge| edge.table)
        .collect();
    assert_eq!(tasks, [Table::Normal, Table::Dev], "front names tasks");
    let mut bad = refusals(&manifest, WORKSPACE, &directory);
    let of_tasks = features_of_tasks();
    bad.extend(own_feature_refusals(
        &manifest, WORKSPACE, &directory, &of_tasks,
    ));
    bad.extend(tasks_fixture_refusals(
        &manifest, WORKSPACE, &directory, &of_tasks,
    ));
    assert!(bad.is_empty(), "{bad:?}");
}

/// Only `tadoru` names `front`, in `[dependencies]` and `[dev-dependencies]` both, and no fuzz
/// workspace names it. The walk finds the other crates, so it reads what it claims to read. Break:
/// add `front.workspace = true` to the manifest of `crates/tasks`, or move the edge of `tadoru` to
/// its `[build-dependencies]`, and this fails.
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
            "tadoru" => assert_eq!(tables, [Table::Normal, Table::Dev], "tadoru"),
            _ => assert!(tables.is_empty(), "{name} names front in {tables:?}"),
        }
    }
    assert!(read > 15, "read {read} manifests, so the walk is wrong");
    let fuzz = fuzz_workspaces();
    assert!(fuzz.len() > 10, "read {} fuzz workspaces", fuzz.len());
    for directory in fuzz {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        let tables = fuzz_tables_of_front(&manifest, &directory);
        assert!(tables.is_empty(), "{} names front", directory.display());
    }
}

/// No manifest turns on `test-support` of `front` outside a dev table, so the fixtures are only in
/// a build of tests. Break: name `front` with `features = ["test-support"]` in `[dependencies]` of
/// `tadoru/Cargo.toml`, and this fails.
#[test]
fn no_build_that_ships_turns_on_the_fixtures_of_front() {
    let of_front = features_of_front();
    let mut found = Vec::new();
    for directory in members() {
        let manifest = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        for problem in ships_the_fixtures(&manifest, WORKSPACE, &directory, &of_front) {
            found.push(format!("{}: {problem}", directory.display()));
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

/// A feature of `front` but `test-support` that turns on `test-support` is refused, by itself, by
/// the default features and through a chain of features. So is a feature that turns on
/// `test-support` of `tasks`, by its key or by a rename, and an edge to `tasks` outside the dev
/// table that turns it on, by itself or through the entry of the workspace.
#[test]
fn a_feature_of_front_that_turns_on_fixtures_is_found() {
    let workspace = "[workspace]\nmembers = []\n[workspace.dependencies]\n\
                     tasks = { path = \"crates/tasks\" }\n\
                     fixtures = { package = \"tasks\", path = \"crates/tasks\", features = [\"test-support\"] }\n";
    let nowhere = Path::new("/nonexistent");
    let fixtures = "test-support = [\"dep:rcgen\"]\n";
    let mut of_tasks = BTreeMap::new();
    of_tasks.insert(
        String::from("test-support"),
        vec![String::from("dep:tracing-subscriber")],
    );
    of_tasks.insert(String::from("all"), vec![String::from("test-support")]);
    for wrong in [
        format!("[features]\n{fixtures}default = [\"test-support\"]\n"),
        format!("[features]\n{fixtures}console = [\"api/console\", \"test-support\"]\n"),
        format!("[features]\n{fixtures}a = [\"b\"]\nb = [\"test-support\"]\n"),
        String::from(
            "[dependencies]\ntasks.workspace = true\n[features]\nall = [\"tasks/test-support\"]\n",
        ),
        String::from(
            "[dependencies]\njobs = { package = \"tasks\", path = \"../tasks\", optional = true }\n[features]\nall = [\"jobs?/test-support\"]\n",
        ),
        String::from("[dependencies]\ntasks.workspace = true\n[features]\nall = [\"tasks/all\"]\n"),
    ] {
        assert!(
            !own_feature_refusals(&wrong, workspace, nowhere, &of_tasks).is_empty(),
            "{wrong}"
        );
    }
    for right in [
        format!("[features]\n{fixtures}console = [\"api/console\"]\n"),
        String::from(
            "[dependencies]\ntasks.workspace = true\n[features]\ntest-support = [\"tasks/test-support\"]\n",
        ),
        String::from(
            "[dependencies]\ntasks.workspace = true\n[features]\nall = [\"tasks/other\"]\n",
        ),
    ] {
        assert!(
            own_feature_refusals(&right, workspace, nowhere, &of_tasks).is_empty(),
            "{right}"
        );
    }
    for wrong in [
        "[dependencies]\ntasks = { workspace = true, features = [\"test-support\"] }\n",
        "[dependencies]\nfixtures.workspace = true\n",
        "[target.'cfg(unix)'.build-dependencies]\ntasks = { path = \"../tasks\", features = [\"test-support\"] }\n",
        "[dependencies]\ntasks = { workspace = true, features = [\"all\"] }\n",
    ] {
        assert!(
            !tasks_fixture_refusals(wrong, workspace, nowhere, &of_tasks).is_empty(),
            "{wrong}"
        );
    }
    for right in [
        "[dependencies]\ntasks.workspace = true\n",
        "[dev-dependencies]\ntasks = { workspace = true, features = [\"test-support\"] }\n",
    ] {
        assert!(
            tasks_fixture_refusals(right, workspace, nowhere, &of_tasks).is_empty(),
            "{right}"
        );
    }
    // The default features of `tasks` count, unless the edge turns them off.
    of_tasks.insert(String::from("default"), vec![String::from("test-support")]);
    let defaulted = "[dependencies]\ntasks.workspace = true\n";
    assert!(!tasks_fixture_refusals(defaulted, workspace, nowhere, &of_tasks).is_empty());
    let off = "[dependencies]\ntasks = { workspace = true, default-features = false }\n";
    assert!(tasks_fixture_refusals(off, workspace, nowhere, &of_tasks).is_empty());
}

/// A fuzz workspace that names `front` through a rename of its own `[workspace.dependencies]` is
/// found, and one that names other crates is not.
#[test]
fn a_fuzz_workspace_that_names_front_is_found() {
    let directory = Path::new("/nonexistent/fuzz");
    let renamed = "[package]\nname = \"x-fuzz\"\n[workspace]\n[workspace.dependencies]\n\
                   listeners = { package = \"front\", path = \"../../crates/front\" }\n\
                   [dependencies]\nlisteners.workspace = true\n";
    assert_eq!(fuzz_tables_of_front(renamed, directory), [Table::Normal]);
    let by_path = "[package]\nname = \"x-fuzz\"\n[workspace]\n[workspace.dependencies]\n\
                   edge = { path = \"../../front\" }\n[dependencies]\nedge.workspace = true\n";
    assert_eq!(fuzz_tables_of_front(by_path, directory), [Table::Normal]);
    let other = "[package]\nname = \"x-fuzz\"\n[workspace]\n[workspace.dependencies]\n\
                 core = { package = \"tadoru-core\", path = \"../../core\" }\n\
                 [dependencies]\ncore.workspace = true\nlibfuzzer-sys = \"0.4\"\n";
    assert!(fuzz_tables_of_front(other, directory).is_empty());
}

/// Each refused edge fails in each form that a manifest can hide it in: a plain table, a table of
/// its own, a `package =` rename, a target with a path, the build table and a path rename. In the
/// dev table it passes. `tasks` in the build table fails, and in the normal or the dev table
/// passes.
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
    let mut of_front = BTreeMap::new();
    of_front.insert(
        String::from("test-support"),
        vec![String::from("dep:rcgen")],
    );
    of_front.insert(String::from("console"), vec![String::from("api/console")]);
    of_front.insert(String::from("all"), vec![String::from("fixtures")]);
    of_front.insert(String::from("fixtures"), vec![String::from("test-support")]);
    for shipped in [
        "[dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[target.'cfg(unix)'.dependencies]\nfront = { path = \"../front\", features = [\"test-support\"] }\n",
        "[build-dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[dependencies]\nfixtures.workspace = true\n",
        "[dependencies]\nfront = { workspace = true, features = [\"all\"] }\n",
        "[dependencies]\nfront.workspace = true\n[features]\nall = [\"front/test-support\"]\n",
        "[dependencies]\nfront = { workspace = true, optional = true }\n[features]\nall = [\"front?/test-support\"]\n",
        "[dependencies]\nlisteners = { package = \"front\", path = \"../front\" }\n[features]\nall = [\"listeners/test-support\"]\n",
        "[dependencies]\nlisteners = { package = \"front\", path = \"../front\", optional = true }\n[features]\nall = [\"listeners?/test-support\"]\n",
        "[dependencies]\nedge.workspace = true\n[features]\nall = [\"edge/test-support\"]\n",
        "[dependencies]\nfront.workspace = true\n[features]\nall = [\"front/all\"]\n",
    ] {
        assert!(
            !ships_the_fixtures(shipped, workspace, nowhere, &of_front).is_empty(),
            "{shipped}"
        );
    }
    for allowed in [
        "[dependencies]\nfront.workspace = true\n[dev-dependencies]\nfront = { workspace = true, features = [\"test-support\"] }\n",
        "[target.'cfg(unix)'.dev-dependencies]\nfixtures.workspace = true\n",
        "[dependencies]\nfront.workspace = true\n[features]\nconsole = [\"front/console\"]\n",
        "[dependencies]\nfrontier = \"1\"\n[features]\nall = [\"frontier/test-support\"]\n",
    ] {
        assert!(
            ships_the_fixtures(allowed, workspace, nowhere, &of_front).is_empty(),
            "{allowed}"
        );
    }
    // The default features of `front` count, unless an entry turns them off.
    of_front.insert(String::from("default"), vec![String::from("test-support")]);
    let defaulted = "[dependencies]\nfront.workspace = true\n";
    assert!(!ships_the_fixtures(defaulted, workspace, nowhere, &of_front).is_empty());
    let off = "[dependencies]\nfront = { workspace = true, default-features = false }\n";
    assert!(ships_the_fixtures(off, workspace, nowhere, &of_front).is_empty());
}
