//! Every test hook that a `cfg` names by a test feature is behind `debug_assertions` as well.
//!
//! The features `test-support`, `test-routes` and `test-flight` are on in a build of
//! `cargo build --release --all-targets`, because the dev-dependencies of `api`, `pipeline` and
//! `tadoru` turn them on. A hook behind the feature alone is then in a release binary. A hook
//! behind `debug_assertions` too is not, and each carries a twin of its name that fails a release
//! build where the gate is lost. The twin
//! guards the hooks that exist. This test guards the next one: it reads every Rust file of
//! `crates/` and `tadoru/` and refuses a `cfg` whose predicate names one of the features without
//! `debug_assertions` anywhere in it. A twin or a fallback names `debug_assertions` as well, and
//! passes. A fixture that only adds to the crate and changes no production path may stay on the
//! feature alone, and `ADDITIVE` names it with the reason.
//!
//! A hook with no `cfg` at all cannot be found that way, so a second rule reads the names: a
//! `pub fn` whose name ends in `_for_tests` needs a `cfg` that names `test` or `debug_assertions`,
//! unless it sits in a module that only a test builds.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// The features that open a hook.
const FEATURES: [&str; 3] = ["test-support", "test-routes", "test-flight"];

/// Fixtures that stay on the feature alone: the file as its path ends, the whole predicate, how
/// many gates of the file hold it, and why each fixture changes no production path. A predicate
/// matches an entry only where it is the same text, so a wider one, or `not(..)` around it, is
/// refused. The test fails on an entry whose file holds that predicate a number of times other
/// than its count, so the list does not outlive its fixtures and an entry lets no new gate of its
/// file through, and on a path that ends more than one file (`each_fixture_names_one_file`), so an
/// entry lets through no file of another crate.
const ADDITIVE: &[(&str, &str, usize, &str)] = &[
    (
        "crates/sqlite-base/src/open.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`open::open`, which opens a database for a test with the default of SQLite and which no \
         path of production calls",
    ),
    (
        "crates/query-log/src/lib.rs",
        "any(test, feature = \"test-support\")",
        2,
        "`testing`, which builds the rows of a test, and `test_pages`, which reads the pages of a \
         database file for a test. No path of production calls either",
    ),
    (
        "crates/tasks/src/aname.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing::Kept`, which keeps the log lines of a test for it to read and which no path of \
         production calls",
    ),
    (
        "crates/tasks/src/learned.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, which builds the stubs, the revisions and what a stub learned for a test and \
         which no path of production calls",
    ),
];

#[test]
fn every_hook_of_a_test_feature_is_behind_debug_assertions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for top in ["crates", "tadoru"] {
        collect(&root.join(top), &mut files);
    }
    assert!(
        files.len() > 100,
        "found {} files, so the scan is wrong",
        files.len()
    );

    let mut bad = Vec::new();
    let mut used = vec![0_usize; ADDITIVE.len()];
    for file in &files {
        let shown = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        let text = fs::read_to_string(file).expect("a Rust file");
        for (line, predicate) in predicates(&text) {
            if !names_a_feature(&predicate) || predicate.contains("debug_assertions") {
                continue;
            }
            let allowed = ADDITIVE.iter().position(|(path, held, _, _)| {
                shown.replace('\\', "/").ends_with(path) && predicate == *held
            });
            match allowed {
                Some(index) => used[index] += 1,
                None => bad.push(format!("{shown}:{line}: cfg({predicate})")),
            }
        }
    }
    assert!(
        bad.is_empty(),
        "these predicates name a test feature without `debug_assertions`, so a release build of \
         `--all-targets` holds what they gate. Add `debug_assertions`, or list a fixture that \
         changes no production path in `ADDITIVE` with its reason:\n{}",
        bad.join("\n")
    );
    let mut bare = Vec::new();
    for file in &files {
        let shown = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        if shown.contains("/tests/") {
            continue;
        }
        let text = fs::read_to_string(file).expect("a Rust file");
        for (line, name) in ungated_hooks(&text) {
            bare.push(format!("{shown}:{line}: pub fn {name}"));
        }
    }
    assert!(
        bare.is_empty(),
        "these hooks have no `cfg` that names `test` or `debug_assertions`, so every build holds \
         them. Gate each like the hooks of `config` and give it a twin:\n{}",
        bare.join("\n")
    );
    for (index, (path, held, gates, reason)) in ADDITIVE.iter().enumerate() {
        assert!(
            used[index] == *gates,
            "ADDITIVE names {path} with `{held}` {gates} times ({reason}), and {} predicates of \
             the file match it",
            used[index]
        );
    }
}

/// Each path of [`ADDITIVE`] ends exactly one file of the scan, so an entry for a file of one crate
/// lets through no file of the same name in another. Break: the path `src/telemetry.rs`, which ends
/// the telemetry module of nine crates.
#[test]
fn each_fixture_names_one_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for top in ["crates", "tadoru"] {
        collect(&root.join(top), &mut files);
    }
    let shown: Vec<String> = files
        .iter()
        .map(|file| {
            file.strip_prefix(&root)
                .unwrap_or(file)
                .display()
                .to_string()
                .replace('\\', "/")
        })
        .collect();
    for (path, _, _, _) in ADDITIVE {
        let ending: Vec<&String> = shown.iter().filter(|file| file.ends_with(path)).collect();
        assert_eq!(ending.len(), 1, "{path} ends {ending:?}");
    }
}

/// Whether the predicate has `feature = "<name>"` for one of the features.
fn names_a_feature(predicate: &str) -> bool {
    FEATURES
        .iter()
        .any(|name| predicate.contains(&format!("feature = \"{name}\"")))
}

/// The Rust files under `directory`, but not the build output or the fuzz workspaces, which have
/// their own manifests and no hooks.
fn collect(directory: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "fuzz" {
                collect(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && name != "hook_gates.rs"
        {
            files.push(path);
        }
    }
}

/// The text between the parentheses of each `cfg(`, `cfg_attr(` and `cfg!(` in `source`, with the
/// line it starts on. Comments are dropped first, and a predicate may span lines.
fn predicates(source: &str) -> Vec<(usize, String)> {
    let code: Vec<String> = source.lines().map(without_comment).collect();
    let flat = code.join("\n");
    let bytes = flat.as_bytes();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = flat[from..].find("cfg") {
        let start = from + at;
        from = start + 3;
        let before = flat[..start].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let mut open = start + 3;
        if flat[open..].starts_with("_attr") {
            open += 5;
        }
        if flat[open..].starts_with('!') {
            open += 1;
        }
        if bytes.get(open) != Some(&b'(') {
            continue;
        }
        let (mut depth, mut quoted, mut end) = (0_i32, false, open);
        for (offset, byte) in bytes[open..].iter().enumerate() {
            match byte {
                b'"' => quoted = !quoted,
                b'(' if !quoted => depth += 1,
                b')' if !quoted => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        let line = flat[..start].matches('\n').count() + 1;
        found.push((
            line,
            flat[open + 1..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    found
}

/// `line` up to a `//` that is not inside a string.
fn without_comment(line: &str) -> String {
    let mut quoted = false;
    let mut previous = '\0';
    for (index, c) in line.char_indices() {
        match c {
            '"' if previous != '\\' => quoted = !quoted,
            '/' if !quoted && previous == '/' => return line[..index - 1].to_string(),
            _ => {}
        }
        previous = c;
    }
    line.to_string()
}

#[test]
fn the_scan_reads_a_predicate_that_spans_lines_and_skips_comments_and_twins() {
    let source = "// cfg(feature = \"test-support\") in a comment\n\
                  #[cfg(any(\n    test,\n    feature = \"test-support\"\n))]\n\
                  #[cfg(all(not(test), not(debug_assertions), feature = \"test-routes\"))]\n\
                  #[cfg(all(debug_assertions, feature = \"test-flight\"))]\n";
    let found = predicates(source);
    let lines: Vec<_> = found
        .iter()
        .filter(|(_, predicate)| {
            names_a_feature(predicate) && !predicate.contains("debug_assertions")
        })
        .map(|(line, _)| *line)
        .collect();
    assert_eq!(found.len(), 3, "{found:?}");
    assert_eq!(lines, [2], "{found:?}");
}

/// The `pub fn` items named `*_for_tests` in `source` that have no `cfg` naming `test` or
/// `debug_assertions` above them and sit in no module that `cfg(test)` builds alone, with the line
/// and the name.
fn ungated_hooks(source: &str) -> Vec<(usize, String)> {
    let lines: Vec<String> = source.lines().map(without_comment).collect();
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("pub fn ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.ends_with("_for_tests") {
            continue;
        }
        if names_a_test_gate(&attributes_above(source, index)) || in_a_test_module(&lines, index) {
            continue;
        }
        found.push((index + 1, name));
    }
    found
}

/// The attribute lines, joined, right above line `index` of `source`.
fn attributes_above(source: &str, index: usize) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut at = index;
    let mut out = Vec::new();
    while at > 0 {
        let above = lines[at - 1].trim_start();
        if above.starts_with("#[") || above.starts_with("///") {
            out.push(above);
            at -= 1;
        } else {
            break;
        }
    }
    out.join(" ")
}

/// Whether some `cfg(...)` among the attributes names `test` or `debug_assertions`.
fn names_a_test_gate(attributes: &str) -> bool {
    predicates(attributes).iter().any(|(_, predicate)| {
        // The words outside the quotes, so `feature = "test-support"` does not name `test`.
        let outside: String = predicate
            .split('"')
            .step_by(2)
            .collect::<Vec<_>>()
            .join(" ");
        outside
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == "test" || word == "debug_assertions")
    })
}

/// Whether line `index` lies in an inline `mod` that has `cfg(test)` among its attributes.
fn in_a_test_module(lines: &[String], index: usize) -> bool {
    let mut depth = lines[index].len() - lines[index].trim_start().len();
    for at in (0..index).rev() {
        let line = &lines[at];
        let indent = line.len() - line.trim_start().len();
        if line.trim().is_empty() || indent >= depth {
            continue;
        }
        if line.trim_start().contains("mod ") && line.trim_end().ends_with('{') {
            let mut up = at;
            while up > 0 && lines[up - 1].trim_start().starts_with("#[") {
                up -= 1;
            }
            if lines[up..at]
                .iter()
                .any(|attribute| attribute.contains("cfg(test)"))
            {
                return true;
            }
        }
        depth = indent;
        if depth == 0 {
            break;
        }
    }
    false
}

#[test]
fn a_hook_with_no_cfg_is_found_and_a_gated_one_or_one_in_a_test_module_is_not() {
    let source = "impl Store {\n    pub fn lock_for_tests(&self) {}\n\n    \
                  #[doc(hidden)]\n    #[cfg(any(test, all(debug_assertions, feature = \"test-support\")))]\n    \
                  pub fn gated_for_tests(&self) {}\n\n    #[cfg(feature = \"test-support\")]\n    \
                  pub fn feature_only_for_tests(&self) {}\n}\n\n#[cfg(test)]\nmod tests {\n    \
                  pub fn inside_for_tests() {}\n}\n";
    let found = ungated_hooks(source);
    let names: Vec<&str> = found.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(
        names,
        ["lock_for_tests", "feature_only_for_tests"],
        "{found:?}"
    );
}
