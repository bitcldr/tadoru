//! Every fuzz target of this crate runs in CI and in the nightly fuzz job.
//!
//! A target that no workflow names is never fuzzed after its first local run, and nothing says so.
//! The matrices of `.github/workflows/ci.yml` and `.github/workflows/nightly-fuzz.yml` list each
//! target by hand, so this test holds them to the binaries of `fuzz/Cargo.toml`.

use std::path::Path;

/// The names of the `[[bin]]` sections of the fuzz manifest.
fn fuzz_targets(manifest: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if let (true, Some(rest)) = (in_bin, line.strip_prefix("name = ")) {
            targets.push(rest.trim_matches('"').to_owned());
        }
    }
    targets
}

#[test]
fn every_fuzz_target_is_in_both_workflow_matrices() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
    };
    let targets = fuzz_targets(&read(&crate_dir.join("fuzz/Cargo.toml")));
    assert!(
        targets.len() > 10,
        "found only {targets:?} in fuzz/Cargo.toml"
    );

    let workflows = crate_dir.join("../../.github/workflows");
    for workflow in ["ci.yml", "nightly-fuzz.yml"] {
        let text = read(&workflows.join(workflow));
        // The entries of the matrix as YAML reads them: a whole line `- { ... }`. A line that is
        // commented out starts with `#` and is no entry, so a search of the text would count it.
        let active: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- {"))
            .collect();
        for target in &targets {
            let entry = format!("- {{ crate: dns-proto, target: {target} }}");
            assert!(
                active.contains(&entry.as_str()),
                "{workflow} does not fuzz {target}: add `{entry}` to its matrix"
            );
        }
    }
}
