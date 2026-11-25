//! `file-io` is a leaf: it depends on no crate of the workspace, so a crate that only needs a write
//! that no reader sees half of, or the line where a TOML file stopped reading, does not build the
//! configuration and the stores for it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

fn manifest(path: &Path) -> toml::Table {
    let text = std::fs::read_to_string(path).unwrap();
    text.parse().unwrap()
}

/// The names of the crates of the workspace: each entry of `[workspace.dependencies]` with a path.
fn members(root: &toml::Table) -> BTreeSet<String> {
    let dependencies = root["workspace"]["dependencies"].as_table().unwrap();
    dependencies
        .iter()
        .filter(|(_, entry)| entry.get("path").is_some())
        .map(|(name, _)| name.clone())
        .collect()
}

/// Every name in a table of dependencies of `own`, in each of its three kinds.
fn named(own: &toml::Table) -> BTreeSet<String> {
    ["dependencies", "dev-dependencies", "build-dependencies"]
        .iter()
        .filter_map(|kind| own.get(*kind).and_then(toml::Value::as_table))
        .flat_map(|table| table.keys().cloned())
        .collect()
}

/// Break: `tadoru-core.workspace = true` in `[dependencies]` of this crate.
#[test]
fn file_io_names_no_crate_of_the_workspace() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let members = members(&manifest(&here.join("../../Cargo.toml")));
    assert!(
        members.contains("config") && members.contains("file-io"),
        "the scan found the crates of the workspace: {members:?}"
    );
    let own = named(&manifest(&here.join("Cargo.toml")));
    assert!(
        own.contains("toml"),
        "the scan found the dependencies: {own:?}"
    );
    let reached: Vec<&String> = own.intersection(&members).collect();
    assert!(
        reached.is_empty(),
        "file-io names crates of the workspace: {reached:?}"
    );
}
