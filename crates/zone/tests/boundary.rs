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
