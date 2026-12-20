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

#[path = "hook_gates/structure.rs"]
mod structure;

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
        "crates/state/src/owner.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`owner::testing`, which takes the state root for a test and tries again for a moment where \
         a forked child of another test holds the lock. No path of production calls it",
    ),
    (
        "crates/sqlite-base/src/open.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`open::open`, which opens a database for a test with the default of SQLite and which no \
         path of production calls",
    ),
    (
        "crates/query-log/src/flow/running.rs",
        "any(test, feature = \"test-support\")",
        2,
        "`Running::page_of_tests` and `Running::hourly_of_tests`, the typed reads of a page and of \
         the hours with which `testing` reads the rows and the counts of a test. Each is a function \
         of its own beside the read of the route, and no path of production calls either",
    ),
    (
        "crates/query-log/src/lib.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, which builds the rows of a test. No path of production calls it",
    ),
    (
        "crates/query-log/src/flow.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`Feed::record_stamped`, which gives a row of `QueryRow::new` that a test or a bench made \
         the stamp of the flow before its send. `Feed::record` does not call it, and no path of \
         production calls it: the query path makes its rows with `QueryLog::row_of`",
    ),
    (
        "crates/query-log/src/handle.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`QueryLog::record_stamped`, which hands a row of a test to `Feed::record_stamped`. \
         `QueryLog::record` does not call it, and no path of production calls it",
    ),
    (
        "crates/tasks/src/aname.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing::Kept`, which keeps the log lines of a test for it to read and which no path of \
         production calls",
    ),
    (
        "crates/front/src/certificates.rs",
        "any(test, feature = \"test-support\")",
        2,
        "`load`, which reads a pair of certificate files for a test, and `testing`, the certificate \
         files that `make.sh` writes and a file placed at a mode. No path of production calls them",
    ),
    (
        "crates/front/src/listeners.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, the fixtures of the listeners: a loopback address that no other test run takes, \
         the snapshots and the certificates that a test serves, the preflight of a reload, the doors \
         of the API with an account, and the probe of a device. No path of production calls them",
    ),
    (
        "crates/front/src/outbound_ways.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing::proxy_routes`, the routes through a proxy on loopback of a test, which no path of \
         production calls",
    ),
    (
        "crates/front/src/release_check.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, the fakes of the update check: a test authority, a feed over TLS whose answers \
         a test writes, and proxies on loopback. No path of production calls them",
    ),
    (
        "crates/front/src/release_check/task.rs",
        "any(test, feature = \"test-support\")",
        4,
        "`on`, `routes`, `feed` and `running` of `ReleaseCheck`, which read the state of a check \
         for a test and which no path of production calls",
    ),
    (
        "crates/front/src/secrets.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`SecretBook::unset`, a book where no secret is set for a test that reads none, which no \
         path of production calls",
    ),
    (
        "crates/tasks/src/learned.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, which builds the stubs, the revisions and what a stub learned for a test and \
         which no path of production calls",
    ),
    (
        "crates/state/src/state_file.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`testing`, which makes the state file as a start makes it and opens a store of the part \
         `auth` for a test. Its hooks of a write are behind debug assertions, and no path of \
         production calls the rest",
    ),
    (
        "crates/state/src/auth.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`older`, which writes the accounts file of an older build for a test and which no path of \
         production calls",
    ),
    (
        "crates/state/src/control.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`reopen`, which holds `ControlStore::closed_over`: it closes the ledger of a test while \
         the step of the state file runs and takes the ledger that the step gives back. No path \
         of production calls it",
    ),
    (
        "crates/config/src/command/witness.rs",
        "any(test, feature = \"test-support\")",
        1,
        "`WitnessHandle::open_witness`, the start of the witness for a test that ran no step of \
         the state file. The binary calls `open_started` after the step, and no path of \
         production calls it",
    ),
    (
        "crates/state/src/lib.rs",
        "feature = \"test-support\"",
        1,
        "the re-export of `state_file::testing` as `state::testing`, the fixtures of the state file \
         for the tests of other crates, which no path of production calls",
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
        for (line, predicate) in predicates_of(&shown, &text) {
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

/// How the lexer sees a byte of the source.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Code, where a `cfg(` is an attribute or a macro.
    Code,
    /// A string or a char literal, with its quotes, where a `cfg(` is only text.
    Literal,
}

/// `source` without its comments, and the kind of each byte of the result. The lexer knows `//`
/// and nested `/* */` comments, strings with `\"` escapes, raw strings (`r"..."`, `r#"..."#`, and
/// the `b` and `c` forms), and char literals (`'"'`, `'\''`), and tells a char literal from a
/// lifetime. A comment goes, and its newlines stay, so a line number is still the line of the
/// source.
fn lex(source: &str) -> (String, Vec<Kind>) {
    let bytes = source.as_bytes();
    let (mut flat, mut kinds) = (
        Vec::with_capacity(bytes.len()),
        Vec::with_capacity(bytes.len()),
    );
    let mut at = 0;
    let identifier = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
    while at < bytes.len() {
        let byte = bytes[at];
        let (end, kind) = match byte {
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                at += bytes[at..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .unwrap_or(bytes.len() - at);
                continue;
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let mut depth = 0_usize;
                while at < bytes.len() {
                    if bytes[at..].starts_with(b"/*") {
                        depth += 1;
                        at += 2;
                    } else if bytes[at..].starts_with(b"*/") {
                        depth -= 1;
                        at += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if bytes[at] == b'\n' {
                            flat.push(b'\n');
                            kinds.push(Kind::Code);
                        }
                        at += 1;
                    }
                }
                continue;
            }
            b'"' => (string_end(bytes, at + 1), Kind::Literal),
            b'r' | b'b' | b'c' if raw_string_end(bytes, at, identifier).is_some() => (
                raw_string_end(bytes, at, identifier).unwrap_or(at + 1),
                Kind::Literal,
            ),
            b'\'' => match char_end(source, at) {
                Some(end) => (end, Kind::Literal),
                None => (at + 1, Kind::Code),
            },
            _ => (at + 1, Kind::Code),
        };
        flat.extend_from_slice(&bytes[at..end]);
        kinds.extend(std::iter::repeat_n(kind, end - at));
        at = end;
    }
    (String::from_utf8(flat).expect("whole characters"), kinds)
}

/// The index after the closing quote of a string whose body starts at `from`.
fn string_end(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// The index after a raw string (`r"`, `r#"`, `br"`, `cr#"`) that starts at `at`, or `None` where
/// no raw string starts there.
fn raw_string_end(bytes: &[u8], at: usize, identifier: impl Fn(u8) -> bool) -> Option<usize> {
    if at > 0 && identifier(bytes[at - 1]) {
        return None;
    }
    let mut open = at;
    if bytes[open] != b'r' {
        open += 1;
        if bytes.get(open) != Some(&b'r') {
            return None;
        }
    }
    open += 1;
    let hashes = bytes[open..].iter().take_while(|b| **b == b'#').count();
    open += hashes;
    if bytes.get(open) != Some(&b'"') {
        return None;
    }
    let mut close = vec![b'"'];
    close.extend(std::iter::repeat_n(b'#', hashes));
    let body = open + 1;
    Some(
        bytes[body..]
            .windows(close.len())
            .position(|window| window == close.as_slice())
            .map_or(bytes.len(), |found| body + found + close.len()),
    )
}

/// The index after the char literal that starts at `at`, or `None` where the quote opens a
/// lifetime.
fn char_end(source: &str, at: usize) -> Option<usize> {
    let rest = &source[at + 1..];
    let mut chars = rest.chars();
    let first = chars.next()?;
    if first == '\\' {
        // The escaped char may be a quote (`'\''`), so the closing quote is the next one after it.
        let from = 1 + chars.next()?.len_utf8();
        return rest[from..]
            .find('\'')
            .map(|close| at + 1 + from + close + 1);
    }
    (chars.next() == Some('\'')).then(|| at + 1 + first.len_utf8() + 1)
}

/// The text between the parentheses of each `cfg(`, `cfg_attr(` and `cfg!(` in `source`, with the
/// line it starts on. Comments are dropped first, a `cfg(` inside a string or a char literal is
/// not one, and a predicate may span lines. The error is the line of a `cfg(` that no `)` closes.
fn predicates(source: &str) -> Result<Vec<(usize, String)>, usize> {
    let (flat, kinds) = lex(source);
    let bytes = flat.as_bytes();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = flat[from..].find("cfg") {
        let start = from + at;
        from = start + 3;
        if kinds[start] != Kind::Code {
            continue;
        }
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
        let line = flat[..start].matches('\n').count() + 1;
        let (mut depth, mut end) = (0_i32, None);
        for (offset, byte) in bytes[open..].iter().enumerate() {
            if kinds[open + offset] != Kind::Code {
                continue;
            }
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = end.ok_or(line)?;
        found.push((
            line,
            flat[open + 1..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    Ok(found)
}

/// [`predicates`] of the file shown as `shown`, which fails with the file and the line where a
/// `cfg(` has no closing parenthesis.
fn predicates_of(shown: &str, source: &str) -> Vec<(usize, String)> {
    predicates(source).unwrap_or_else(|line| panic!("{shown}:{line}: a `cfg(` that no `)` closes"))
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
    let found = predicates(source).expect("closed");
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
    predicates(attributes)
        .unwrap_or_default()
        .iter()
        .any(|(_, predicate)| {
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

#[test]
fn a_cfg_in_a_string_or_a_char_literal_is_not_a_predicate() {
    let source = concat!(
        "let a = \"say \\\" cfg(feature = \\\"test-support\\\" (\";\n",
        "let b = r\"cfg(feature = \\\"test-flight\\\"\";\n",
        "let c = r#\"a \" cfg(any(feature = \"test-routes\"\"#;\n",
        "let d = '\"'; let e = '\\''; let f: &'static str = \"cfg(\";\n",
        "/* cfg(feature = \"test-support\") /* nested */ cfg( */\n",
        "#[cfg(all(test, feature = \"test-support\"))]\n",
    );
    let found = predicates(source).expect("closed");
    assert_eq!(
        found,
        [(6, "all(test, feature = \"test-support\")".to_string())]
    );
}

#[test]
fn a_cfg_that_no_parenthesis_closes_fails_with_the_line_not_a_slice_panic() {
    assert_eq!(
        predicates("fn a() {}\n#[cfg(any(test, feature = \"x\"]\n"),
        Err(2)
    );
    let outcome = std::panic::catch_unwind(|| predicates_of("crates/x/src/y.rs", "\n\ncfg!(a"));
    let message = *outcome
        .expect_err("a failure")
        .downcast::<String>()
        .expect("a message");
    assert!(message.starts_with("crates/x/src/y.rs:3:"), "{message}");
}

#[test]
fn a_real_gated_hook_is_still_found_beside_strings() {
    let source =
        "const NOTE: &str = \"cfg(\";\n#[cfg(feature = \"test-support\")]\npub fn hook() {}\n";
    let found = predicates(source).expect("closed");
    assert_eq!(found, [(2, "feature = \"test-support\"".to_string())]);
}

/// A file is a test source by its place only under `tests/`, `benches/` or `examples/` right under
/// the root of its crate, so a production file in a folder `tests` of `src` is read by the rules.
/// Break: any path that holds `/tests/`.
#[test]
fn only_the_test_folders_of_a_crate_root_are_test_sources() {
    assert!(structure::test_source(
        "crates/state/tests/release_paths.rs"
    ));
    assert!(structure::test_source("tadoru/tests/hook_gates/rules.rs"));
    assert!(structure::test_source("crates/query-log/benches/write.rs"));
    assert!(structure::test_source("crates/zone/examples/read.rs"));
    assert!(!structure::test_source(
        "crates/config/src/command/tests/twin.rs"
    ));
    assert!(!structure::test_source(
        "tadoru/src/cli/tests/restore_era.rs"
    ));
    assert!(!structure::test_source("crates/tests/src/lib.rs"));
}

/// The scan of one source: the items and their gates, a statement under a gate with the gates of
/// its set on each of its attributes, the calls into the hooks through a nested module and
/// through a name that a `use` binds, a cell, and the place of each.
#[test]
fn the_scan_reads_items_sites_cells_and_calls_with_their_places() {
    let source = "#[cfg(any(test, all(debug_assertions, feature = \"x\")))]\nmod hooks {\n    \
                  pub fn crash(_: u8) {}\n}\n\
                  use hooks::stops;\n\
                  fn a() {\n    #[cfg(test)]\n    #[allow(unused)]\n    let x = 1;\n    \
                  hooks::stops::stop_at(&x);\n    stops::reached(1);\n    \
                  thread_local! { static C: u8 = const { 0 }; }\n}\n";
    let scanned = structure::scan(source);
    let items: Vec<(&str, usize)> = scanned
        .items
        .iter()
        .map(|item| (item.kind.as_str(), item.line))
        .collect();
    assert_eq!(items, [("mod", 2), ("fn", 3), ("use", 5), ("fn", 6)]);
    let crash = &scanned.items[1];
    assert!(crash.public && !crash.no_arguments);
    assert!(scanned.items[3].no_arguments);
    assert_eq!(scanned.items[2].header, "hooks::stops");
    assert_eq!(
        scanned.items[0].own[0].to_string(),
        "any(test, all(debug_assertions, feature = \"x\"))"
    );
    let calls: Vec<(&str, usize, String)> = scanned
        .calls
        .iter()
        .map(|call| {
            (
                call.name.as_str(),
                call.line,
                structure::place(&call.around),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [
            ("stop_at", 10, String::from("a")),
            ("reached", 11, String::from("a"))
        ]
    );
    assert_eq!(scanned.calls[0].arguments, [String::from("&x")]);
    let sites: Vec<(usize, String, &str)> = scanned
        .sites
        .iter()
        .map(|site| (site.line, site.gate.to_string(), site.kind))
        .collect();
    assert_eq!(sites, [(9, String::from("test"), "statement")]);
    assert_eq!(structure::place(&scanned.sites[0].around), "a");
    assert_eq!(scanned.sites[0].head, "let x");
    let cells: Vec<usize> = scanned.cells.iter().map(|(line, _)| *line).collect();
    assert_eq!(cells, [12]);
    let silence = scanned
        .attributes
        .iter()
        .find(|(attribute, _)| attribute.text == "allow(unused)")
        .expect("the allow of the statement");
    assert_eq!(silence.0.place, "a");
    assert_eq!((silence.0.line, silence.0.inner), (8, false));
    assert_eq!(
        silence
            .1
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [String::from("test")]
    );
}

/// A predicate reads and prints back as it is written, and its value holds where `test` and
/// `debug_assertions` are known: on in a test, on in a debug build with the feature, off in a
/// release build.
#[test]
fn a_predicate_reads_prints_and_takes_its_value() {
    let text = "any(test, all(debug_assertions, feature = \"x\"))";
    let predicate = structure::Predicate::parse(text).expect("a predicate");
    assert_eq!(predicate.to_string(), text);
    assert_eq!(predicate.value(Some(true), None), Some(true));
    assert_eq!(predicate.value(Some(false), Some(true)), None);
    assert_eq!(predicate.value(Some(false), Some(false)), Some(false));
    assert!(predicate.names_a_gate());
    assert!(!structure::test_only(std::slice::from_ref(&predicate)));
    assert!(!structure::in_release(std::slice::from_ref(&predicate)));
    let not = structure::Predicate::parse("not(test)").expect("a predicate");
    assert!(structure::in_release(&[not]));
    assert!(structure::Predicate::parse("all(test").is_none());
}

/// The gate of a `mod` line reaches the file of the module, and through it each item there, so a
/// file of tests is no production code and a file of hooks counts as one. The names of the modules
/// above a file go with it.
#[test]
fn the_gate_of_a_mod_line_reaches_its_file() {
    let root = std::env::temp_dir().join(format!("hook-gates-{}", std::process::id()));
    let source = root.join("crates/x/src");
    fs::create_dir_all(source.join("part")).expect("a directory");
    fs::write(
        source.join("lib.rs"),
        "#[cfg(test)]\nmod hooks;\nmod part;\n#[cfg(test)]\nmod checks;\n",
    )
    .expect("lib.rs");
    fs::write(source.join("hooks.rs"), "pub fn crash() {}\n").expect("hooks.rs");
    fs::write(
        source.join("checks.rs"),
        "#![allow(dead_code)]\nfn unused() {}\n",
    )
    .expect("checks");
    fs::write(
        source.join("part.rs"),
        "#[cfg(not(debug_assertions))]\nmod inner;\n",
    )
    .expect("part");
    fs::write(source.join("part/inner.rs"), "fn a() {}\n").expect("inner");
    let files = structure::tree(&root);
    let gate = |name: &str| {
        files
            .iter()
            .find(|file| file.shown.ends_with(name))
            .map(|file| {
                file.gates
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
    };
    assert_eq!(gate("src/hooks.rs"), Some(vec![String::from("test")]));
    assert_eq!(
        gate("part/inner.rs"),
        Some(vec![String::from("not(debug_assertions)")])
    );
    fs::remove_dir_all(&root).expect("the fixture goes");
    let checks = files
        .iter()
        .find(|file| file.shown.ends_with("src/checks.rs"))
        .expect("checks.rs");
    assert_eq!(checks.modules, [String::from("checks")]);
    assert_eq!(checks.krate(), "crates/x");
    assert_eq!(checks.gates_of(&[], &[]), checks.gates);
    let hooks = files
        .iter()
        .find(|file| file.shown.ends_with("src/hooks.rs"))
        .expect("hooks.rs");
    assert!(hooks.in_hooks(&[]) && !checks.in_hooks(&[]));
    assert!(
        !checks.test_tree,
        "a file of src is no test source by its place"
    );
}

/// A `cfg_attr` reads as its gate and the attributes that it puts on, and a silence is an `allow`
/// or an `expect` of `dead_code` or of an `unused` lint, named as a whole lint.
#[test]
fn an_attribute_reads_its_cfg_attr_and_its_silence() {
    let attribute = structure::Attribute {
        text: String::from("cfg_attr(not(any(test, debug_assertions)), allow(dead_code))"),
        line: 1,
        inner: false,
        place: String::from("-"),
    };
    let (gate, rest) = attribute.cfg_attr().expect("a cfg_attr");
    assert_eq!(gate.to_string(), "not(any(test, debug_assertions))");
    assert!(structure::silences(&rest));
    assert!(structure::silences("expect(dead_code, reason = \"x\")"));
    assert!(structure::silences("allow(unused_imports)"));
    assert!(!structure::silences("allow(clippy::unwrap_used)"));
    assert!(!structure::silences("allow(dead_codes)"));
    assert!(!structure::silences("disallow(dead_code)"));
}

/// The tree of a `use` reads as flat paths, and each path through a local module `hooks` binds a
/// name: of a part, or of the module where the path ends at it. A call through either name is a
/// call into the hooks; a `use` that only a test builds, the definition of a function of that
/// name, and a path or a `.` before it give none. Break: the tree of a `use` read as one path,
/// which misses the grouped forms.
#[test]
fn a_use_binds_the_names_of_the_hooks_through_its_whole_tree() {
    assert_eq!(
        structure::use_paths("super::{Message, hooks::stops}"),
        ["super::Message", "super::hooks::stops"]
    );
    assert_eq!(
        structure::use_paths("a::{self, b::{c, d as e}}"),
        ["a", "a::b::c", "a::b::d as e"]
    );
    let bound = |text: &str| structure::use_bindings(text);
    assert_eq!(
        bound("super::{Message, hooks::stops}"),
        [(String::from("stops"), false)]
    );
    assert_eq!(bound("super::hooks as h"), [(String::from("h"), true)]);
    assert_eq!(
        bound("read::{WINDOW_BYTES, hooks as read_hooks}"),
        [(String::from("read_hooks"), true)]
    );
    assert_eq!(bound("super::hooks"), [(String::from("hooks"), true)]);
    assert!(bound("rusqlite::hooks::{AuthAction, Authorization}").is_empty());
    assert!(bound("hooks::*").is_empty());
    assert!(bound("super::test_hooks::open").is_empty());
    let source = "use super::{Message, hooks::grouped};\nuse super::hooks as h;\n\
                  fn a() {\n    grouped::at(1);\n    h::stops::reached(2);\n    \
                  other::grouped::at(3);\n    x.grouped(4);\n}\n\
                  fn grouped(_: u8) {}\n#[cfg(test)]\nuse hooks::only_tests;\n\
                  fn b() {\n    only_tests(5);\n}\n";
    let calls: Vec<(String, usize)> = structure::scan(source)
        .calls
        .iter()
        .map(|call| (call.name.clone(), call.line))
        .collect();
    assert_eq!(
        calls,
        [(String::from("at"), 4), (String::from("reached"), 5)]
    );
}

/// A hook taken as a value, and a call with a turbofish, are read as uses of the hooks: the value
/// with no arguments, the call with its arguments. A type, a constant, a macro and the paths of a
/// `use` are none. Breaks: a turbofish read as the end of the path; the values left out.
#[test]
fn a_hook_taken_as_a_value_or_called_through_a_turbofish_is_read() {
    let source = "use hooks::stops::reached;\nfn b() {\n    spawn(hooks::max_files);\n    \
                  items.for_each(hooks::stops::reached);\n    let f = hooks::x;\n    \
                  hooks::free_room::free_of::<P>(path.clone());\n    \
                  let side = hooks::stops::Side::Before;\n    hooks::say!(1);\n}\n";
    let calls: Vec<(String, usize, bool, Vec<String>)> = structure::scan(source)
        .calls
        .iter()
        .map(|call| {
            (
                call.name.clone(),
                call.line,
                call.taken,
                call.arguments.clone(),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [
            (String::from("max_files"), 3, true, Vec::new()),
            (String::from("reached"), 4, true, Vec::new()),
            (String::from("x"), 5, true, Vec::new()),
            (
                String::from("free_of"),
                6,
                false,
                vec![String::from("path.clone()")]
            ),
        ]
    );
}
