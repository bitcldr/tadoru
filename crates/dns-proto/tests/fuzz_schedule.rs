//! Every fuzz target of the workspace runs in CI, in the smoke fuzz of the night and in the nightly
//! fuzz job.
//!
//! A target that no workflow names is never fuzzed after its first local run, and nothing says so.
//! The matrices of `.github/workflows/ci.yml`, `.github/workflows/scheduled.yml` and
//! `.github/workflows/nightly-fuzz.yml` name each target by hand, so this test holds them to the
//! binaries of each `crates/*/fuzz/Cargo.toml`.
//! It lives in `dns-proto` because that crate has the most targets, but it reads every crate.
//!
//! `ci.yml` and the smoke fuzz of `scheduled.yml` have one row per crate, with its targets in a
//! folded `targets: >-` value, because one job builds a crate once and runs all its targets.
//! `nightly-fuzz.yml` has one row per target, `- { crate: <crate>, target: <target> }`. The binary
//! has its own workspace, `tadoru/fuzz/`, which the files name as the crate `tadoru`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The rows of a workflow matrix, by crate: the `dir` of the row, if it has one, and its targets.
type Rows = BTreeMap<String, (Option<String>, BTreeSet<String>)>;

/// The rows with the directory each workflow job runs in: the `dir` of the row, or else
/// `crates/<crate>`. It must be the parent of the `fuzz/Cargo.toml` that the test found.
type Resolved = BTreeMap<String, (String, BTreeSet<String>)>;

fn resolve(rows: Rows) -> Resolved {
    rows.into_iter()
        .map(|(name, (dir, targets))| {
            let dir = dir.unwrap_or_else(|| format!("crates/{name}"));
            (name, (dir, targets))
        })
        .collect()
}

/// The names of the `[[bin]]` sections of a fuzz manifest.
fn fuzz_targets(manifest: &str) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if let (true, Some(rest)) = (in_bin, line.strip_prefix("name = ")) {
            targets.insert(rest.trim_matches('"').to_owned());
        }
    }
    targets
}

/// The rows of the smoke fuzz matrix of `ci.yml`: each `- crate: <crate>` line and the words of
/// the `targets: >-` value under it, which goes on while its lines are indented deeper than the
/// key. A line that is commented out starts with `#` and is no part of a row.
fn ci_rows(text: &str) -> Rows {
    let mut rows = BTreeMap::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(name) = line.trim().strip_prefix("- crate: ") else {
            continue;
        };
        let mut targets = BTreeSet::new();
        let mut dir = None;
        while let Some(next) = lines.peek() {
            let trimmed = next.trim();
            if trimmed.starts_with("- ") || trimmed.is_empty() {
                break;
            }
            let lead = next.len() - next.trim_start().len();
            let next = lines.next().unwrap_or_default();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some(value) = trimmed.strip_prefix("dir: ") {
                dir = Some(value.trim().to_owned());
            } else if trimmed == "targets: >-" {
                while let Some(word_line) = lines.peek() {
                    let deeper = word_line.len() - word_line.trim_start().len() > lead;
                    if !deeper || word_line.trim().is_empty() {
                        break;
                    }
                    targets.extend(word_line.split_whitespace().map(str::to_owned));
                    lines.next();
                }
            } else {
                assert!(
                    !trimmed.starts_with("targets:"),
                    "ci.yml gives the targets of {name} as `{}`: use a folded `targets: >-` value",
                    next.trim()
                );
            }
        }
        assert!(
            rows.insert(name.to_owned(), (dir, targets)).is_none(),
            "ci.yml has two rows for {name}"
        );
    }
    rows
}

/// The rows of the matrix of `nightly-fuzz.yml`, by crate: each whole line
/// `- { crate: <crate>, target: <target> }`, with any spacing that YAML allows inside the braces.
/// A flow entry that names a crate but no target is an error, so a row the scan cannot read
/// fails the test rather than going unseen.
fn nightly_rows(text: &str) -> Rows {
    let mut rows: Rows = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        let Some(entry) = line
            .strip_prefix('-')
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('{'))
            .and_then(|rest| rest.strip_suffix('}'))
        else {
            continue;
        };
        let field = |key: &str| {
            entry.split(',').find_map(|pair| {
                let (name, value) = pair.split_once(':')?;
                (name.trim() == key).then(|| value.trim().to_owned())
            })
        };
        let Some(name) = field("crate") else {
            continue;
        };
        let target = field("target").unwrap_or_else(|| {
            panic!("nightly-fuzz.yml has a row of {name} with no target: {line}")
        });
        let dir = field("dir");
        let row = rows.entry(name.clone()).or_default();
        assert!(
            row.0.is_none() || dir.is_none() || row.0 == dir,
            "nightly-fuzz.yml gives {name} two dirs"
        );
        row.0 = row.0.take().or(dir);
        row.1.insert(target);
    }
    rows
}

/// The root of the repository.
fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
}

/// One file of `.github/workflows/`, as text.
fn workflow(name: &str) -> String {
    read(&root().join(".github/workflows").join(name))
}

/// Each fuzz workspace with its directory and its targets, from the manifests.
fn expected() -> Resolved {
    let root = root();
    let mut expected: Resolved = BTreeMap::new();
    let crates = root.join("crates");
    let entries = std::fs::read_dir(&crates)
        .unwrap_or_else(|error| panic!("reading {}: {error}", crates.display()));
    for entry in entries {
        let dir = entry
            .unwrap_or_else(|error| panic!("reading {}: {error}", crates.display()))
            .path();
        let manifest = dir.join("fuzz/Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let name = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_else(|| panic!("a crate directory without a name: {}", dir.display()))
            .to_owned();
        let targets = fuzz_targets(&read(&manifest));
        assert!(
            !targets.is_empty(),
            "{} names no [[bin]]",
            manifest.display()
        );
        expected.insert(name.clone(), (format!("crates/{name}"), targets));
    }
    // The binary has its own fuzz workspace, `tadoru/fuzz/`, which the workflows name as the
    // crate `tadoru`, with a `dir` of `tadoru`.
    let binary = root.join("tadoru/fuzz/Cargo.toml");
    let targets = fuzz_targets(&read(&binary));
    assert!(!targets.is_empty(), "{} names no [[bin]]", binary.display());
    assert!(
        expected
            .insert("tadoru".to_owned(), ("tadoru".to_owned(), targets))
            .is_none(),
        "a crate named tadoru has a fuzz workspace too"
    );
    assert!(
        expected
            .get("dns-proto")
            .is_some_and(|(_, targets)| targets.len() > 10),
        "found only {expected:?} under crates/*/fuzz"
    );
    expected
}

#[test]
fn every_fuzz_target_is_in_each_workflow_list() {
    let expected = expected();

    let ci = ci_rows(&workflow("ci.yml"));
    assert_eq!(
        resolve(ci),
        expected,
        "the fuzz rows of ci.yml must name each crate with a fuzz workspace, and each of its \
         targets in `targets: >-`"
    );
    let smoke = ci_rows(&workflow("scheduled.yml"));
    assert_eq!(
        resolve(smoke),
        expected,
        "the smoke fuzz rows of scheduled.yml must name each crate with a fuzz workspace, and each \
         of its targets in `targets: >-`"
    );
    let nightly = nightly_rows(&workflow("nightly-fuzz.yml"));
    assert_eq!(
        resolve(nightly),
        expected,
        "nightly-fuzz.yml must have `- {{ crate: <crate>, target: <target> }}` for each fuzz target"
    );
}

#[test]
fn the_rows_of_ci_read_a_folded_list_and_stop_at_the_next_row() {
    let text = "\
        include:
          - crate: one
            targets: >-
              a b
              c
          # - crate: gone
          - crate: two
            # targets: >- z
            targets: >-
              d
          - crate: three
            dir: elsewhere
            targets: >-
              e
    steps:
      - uses: x
";
    let rows = ci_rows(text);
    let set = |words: &[&str]| {
        words
            .iter()
            .map(|w| (*w).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows["one"], (None, set(&["a", "b", "c"])));
    assert_eq!(rows["two"], (None, set(&["d"])));
    assert_eq!(rows["three"], (Some("elsewhere".to_owned()), set(&["e"])));
}

#[test]
fn the_rows_of_nightly_read_any_spacing_inside_the_braces() {
    let text = "\
          - { crate: api, target: settings_body }
          -   {crate: api,target:   extra}
          # - { crate: api, target: gone }
          - { crate: other, dir: elsewhere, target: one }
          - { os: linux }
";
    let rows = nightly_rows(text);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows["api"],
        (
            None,
            ["settings_body", "extra"]
                .iter()
                .map(|w| (*w).to_owned())
                .collect::<BTreeSet<_>>()
        )
    );
    assert_eq!(rows["other"].0.as_deref(), Some("elsewhere"));
}
