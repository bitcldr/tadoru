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

#[path = "hook_gates/rules.rs"]
mod rules;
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
    assert_eq!(
        found(&files),
        [('a', 1)],
        "the plain allow of a file of tests alone"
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

/// The baseline of the rules of the hooks: one line for each finding, by its rule, file, place and
/// text with no line number, and the gates of rule (e). The test reads both as multisets, so a new
/// finding fails even where another of its file goes in the same diff, and so does a finding that
/// went or a gate with other text, until the file changes in the same diff, where a review reads
/// it. `TADORU_WRITE_HOOK_BASELINE=1 cargo test -p tadoru --test hook_gates` writes the file
/// again.
const BASELINE: &str = "tests/hook_gates/baseline.tsv";

/// The module of `resolver` that reads the routes of the walk from the environment has its exact
/// gate, and its twin is there. The baseline holds no gate of a module of `resolver`. Breaks: the
/// twin deleted, which no build shows; the feature dropped from the gate of the module.
#[test]
fn the_reader_of_the_walk_routes_keeps_its_gate_and_its_twin() {
    let text = fs::read_to_string(repository().join("crates/resolver/src/lib.rs"))
        .expect("the root of the crate");
    for item in [
        "\n#[cfg(any(test, all(debug_assertions, feature = \"test-routes\")))]\nmod walk_routes;\n",
        "\n#[cfg(all(not(test), not(debug_assertions), feature = \"test-routes\"))]\n\
         mod walk_routes {}\n",
    ] {
        assert!(text.contains(item), "`resolver` does not hold {item}");
    }
    assert_eq!(text.matches("mod walk_routes").count(), 2, "one of each");
}

/// Each crate, and whether the rules (a) to (d), (f) and (g) find nothing in it (`true`), or a
/// line of the baseline holds each finding (`false`). A crate that this list does not name fails,
/// so a new crate is read from its start.
const CRATES: &[(&str, bool)] = &[
    ("crates/acme", false),
    ("crates/api", false),
    ("crates/blocklist", true),
    ("crates/blocklist-sources", false),
    ("crates/cache", false),
    ("crates/cert-files", false),
    ("crates/config", false),
    ("crates/console-files", true),
    ("crates/core", true),
    ("crates/dns-proto", false),
    ("crates/file-io", true),
    ("crates/front", false),
    ("crates/http3-quic", false),
    ("crates/outbound", true),
    ("crates/pipeline", false),
    ("crates/query-log", false),
    ("crates/resolver", false),
    ("crates/server", false),
    ("crates/settings", true),
    ("crates/sqlite-base", false),
    ("crates/state", true),
    ("crates/tasks", false),
    ("crates/zone", false),
    ("crates/zone-store", true),
    ("tadoru", false),
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn the_hooks_keep_their_gates_and_the_baseline_holds() {
    let files = structure::tree(&repository());
    assert!(files.len() > 100, "found {} files", files.len());
    let found = rules::baseline(&files);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(BASELINE);
    if std::env::var_os("TADORU_WRITE_HOOK_BASELINE").is_some() {
        fs::write(&path, found.join("\n") + "\n").expect("the baseline is written");
        return;
    }
    let held = fs::read_to_string(&path).expect("the baseline of the hooks");
    let held: Vec<String> = held.lines().map(str::to_owned).collect();
    let (missing, gone) = rules::differences(&found, &held);
    let detail: Vec<String> = rules::findings(&files)
        .into_iter()
        .filter(|finding| missing.contains(&finding.key()))
        .map(|finding| {
            format!(
                "  ({}) {}:{}: {}",
                finding.rule, finding.file, finding.line, finding.what
            )
        })
        .collect();
    assert!(
        missing.is_empty() && gone.is_empty(),
        "the hooks differ from {BASELINE}. A new line is a new finding or a new gate, and a line \
         that went is a finding that went or a gate that changed. Fix the code, or write the file \
         again with TADORU_WRITE_HOOK_BASELINE=1 where the change is meant, so a review reads it.\n\
         new:\n{}\ngone:\n{}\nwhere:\n{}",
        missing
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n"),
        gone.iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n"),
        detail.join("\n")
    );
}

/// Each crate of the tree is in [`CRATES`], and a crate that it marks clean has no count in the
/// baseline. Break: a crate taken out of the list, or a finding in a clean crate.
#[test]
fn every_crate_is_named_and_a_clean_one_has_no_finding() {
    let files = structure::tree(&repository());
    let crates: std::collections::BTreeSet<String> =
        files.iter().map(structure::File::krate).collect();
    let named: std::collections::BTreeSet<String> =
        CRATES.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(crates, named, "the crates of the tree and of CRATES");
    let findings = rules::findings(&files);
    for (name, clean) in CRATES {
        let found: Vec<String> = findings
            .iter()
            .filter(|finding| finding.file.starts_with(&format!("{name}/")))
            .map(|finding| {
                format!(
                    "({}) {}:{}: {}",
                    finding.rule, finding.file, finding.line, finding.what
                )
            })
            .collect();
        if *clean {
            assert!(
                found.is_empty(),
                "{name} is clean, and the rules find:\n{}",
                found.join("\n")
            );
        } else {
            assert!(
                !found.is_empty(),
                "{name} has no finding, so mark it clean in CRATES"
            );
        }
    }
}

/// A file of `src` for a fixture, with the gates of its `mod` line and the modules above it.
fn fixture(shown: &str, modules: &[&str], gates: &[&str], source: &str) -> structure::File {
    structure::File {
        shown: shown.to_owned(),
        source: structure::scan(source),
        gates: gates
            .iter()
            .map(|gate| structure::Predicate::parse(gate).expect("a predicate"))
            .collect(),
        modules: modules.iter().map(|name| (*name).to_owned()).collect(),
        test_tree: false,
    }
}

/// The rules of each finding of `files`, with the line.
fn found(files: &[structure::File]) -> Vec<(char, usize)> {
    rules::findings(files)
        .into_iter()
        .map(|finding| (finding.rule, finding.line))
        .collect()
}

#[test]
fn rule_a_finds_each_form_of_a_silence() {
    let source = "#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]\n\
                  mod a {}\n\
                  #[cfg_attr(\n    not(any(test, all(debug_assertions, feature = \"x\"))),\n    \
                  allow(unused_mut)\n)]\nfn b() {}\n\
                  #[cfg_attr(not(test), expect(dead_code))]\nfn c() {}\n\
                  #[cfg(test)]\n#[allow(dead_code)]\nmod d {}\n\
                  #[cfg(all(not(test), not(debug_assertions), feature = \"x\"))]\n\
                  #[allow(dead_code)]\nfn e() {}\n\
                  #[cfg_attr(not(unix), allow(dead_code))]\nfn f() {}\n\
                  #[cfg(test)]\n#[allow(dead_code)]\nfn helper() {}\n\
                  struct S {\n    #[cfg(test)]\n    #[expect(dead_code, reason = \"x\")]\n    held: u8,\n}\n\
                  #[cfg(any(test, feature = \"x\"))]\n#[allow(dead_code)]\nmod testing {}\n\
                  #[cfg(unix)]\n#[allow(dead_code)]\nfn plain() {}\n\
                  #[cfg(any(test, feature = \"x\"))]\nmod inline {\n    #![allow(dead_code)]\n}\n";
    let files = [
        fixture("crates/x/src/lib.rs", &[], &[], source),
        fixture(
            "crates/x/src/testing.rs",
            &["testing"],
            &["any(test, feature = \"x\")"],
            "#![allow(dead_code)]\nfn a() {}\n",
        ),
    ];
    assert_eq!(
        found(&files),
        [
            ('a', 1),
            ('a', 3),
            ('a', 8),
            ('a', 11),
            ('a', 19),
            ('a', 23),
            ('a', 27),
            ('a', 34),
            ('b', 24),
            ('a', 1)
        ]
    );
}

#[test]
fn rule_b_finds_a_gated_statement_field_and_cfg_outside_hooks() {
    let source = "fn a() {\n    #[cfg(test)]\n    crash();\n}\n\
                  struct B {\n    #[cfg(debug_assertions)]\n    held: u8,\n}\n\
                  const C: usize = if cfg!(test) { 1 } else { 2 };\n\
                  fn d() {\n    #[cfg(unix)]\n    plain();\n}\n\
                  #[cfg(any(test, debug_assertions))]\n\
                  mod hooks {\n    fn e() {\n        #[cfg(test)]\n        inside();\n    }\n}\n\
                  #[cfg(test)]\nmod tests {\n    fn f() {\n        #[cfg(debug_assertions)]\n        \
                  t();\n    }\n}\n";
    let files = [fixture("crates/x/src/lib.rs", &[], &[], source)];
    assert_eq!(found(&files), [('b', 3), ('b', 7), ('b', 9)]);
}

/// A variant of [`rules::ALLOWED_VARIANTS`] and its arms pass under its gate, and an arm under
/// another gate and another site of the file under the same gate are found. Break: the allowance
/// by the file and the gate alone, or no allowance.
#[test]
fn rule_b_takes_an_allowed_variant_and_its_arms_alone() {
    let source = "enum Versions {\n    #[cfg(test)]\n    Store(u32),\n    Parts,\n}\n\
                  fn a(versions: Versions) {\n    match versions {\n        #[cfg(test)]\n        \
                  Versions::Store(_) => {}\n        Versions::Parts => {}\n    }\n    \
                  #[cfg(test)]\n    crash();\n}\n\
                  fn b(versions: Versions) {\n    match versions {\n        \
                  #[cfg(debug_assertions)]\n        Self::Store(_) => {}\n        _ => {}\n    }\n}\n";
    let files = [
        fixture("crates/state/src/rewrite.rs", &["rewrite"], &[], source),
        fixture("crates/x/src/lib.rs", &[], &[], source),
    ];
    assert_eq!(
        found(&files),
        [
            ('b', 13),
            ('b', 18),
            ('b', 3),
            ('b', 9),
            ('b', 13),
            ('b', 18)
        ]
    );
}

#[test]
fn rule_c_finds_a_cell_outside_hooks() {
    let source = "thread_local! { static A: u8 = const { 0 }; }\n\
                  #[cfg(any(test, debug_assertions))]\n\
                  mod hooks { thread_local! { static B: u8 = const { 0 }; } }\n";
    let files = [
        fixture("crates/x/src/lib.rs", &[], &[], source),
        fixture(
            "crates/x/src/hooks.rs",
            &["hooks"],
            &["test"],
            "thread_local! { static C: u8 = const { 0 }; }\n",
        ),
    ];
    assert_eq!(found(&files), [('c', 1)]);
}

#[test]
fn rule_d_takes_a_fallback_and_a_twin_and_refuses_an_open_hook() {
    let source = "mod hooks {\n\
                  #[cfg(test)]\npub fn crash(_: u8) {}\n\
                  #[cfg(not(test))]\n#[inline(always)]\npub fn crash(_: u8) {}\n\
                  #[cfg(any(test, all(debug_assertions, feature = \"x\")))]\npub fn set_for_tests() {}\n\
                  #[cfg(all(not(test), not(debug_assertions), feature = \"x\"))]\n\
                  #[allow(dead_code)]\nfn set_for_tests() {}\n\
                  pub fn open() {}\n\
                  #[cfg(not(debug_assertions))]\npub fn wide() {}\n}\n";
    let files = [fixture("crates/x/src/lib.rs", &[], &[], source)];
    assert_eq!(found(&files), [('d', 12), ('d', 14)]);
}

#[test]
fn rule_f_takes_lazy_arguments_alone() {
    for argument in [
        "|| 1",
        "move |x| x",
        "&self.zone",
        "&mut held",
        "CrashBefore::Mark",
        "Step::At(3)",
        "*pause",
        "0",
        "true",
        "\"name\"",
        "id",
    ] {
        assert!(rules::lazy(argument), "{argument}");
    }
    for argument in [
        "&make_value()",
        "zone.clone()",
        "format!(\"{x}\")",
        "String::from(\"x\")",
        "id.to_owned()",
        "Step::At(f())",
    ] {
        assert!(!rules::lazy(argument), "{argument}");
    }
    let source = "fn a() {\n    hooks::planned(&id);\n    hooks::planned(id.clone());\n    \
                  hooks::stops::stop_at(name.to_string());\n}\n";
    let values = "fn b() {\n    spawn(hooks::max_files);\n    \
                  hooks::free_room::free_of::<P>(path.clone());\n    \
                  let side = hooks::stops::Side::Before;\n}\n";
    let files = [
        fixture("crates/x/src/lib.rs", &[], &[], source),
        fixture("crates/y/src/lib.rs", &[], &[], values),
    ];
    assert_eq!(found(&files), [('f', 3), ('f', 4), ('f', 2), ('f', 3)]);
}

#[test]
fn rule_g_finds_a_gated_item_outside_hooks_in_a_crate_of_the_hooks() {
    let source = "#[cfg(test)]\nfn helper() {}\n\
                  #[cfg(test)]\nmod tests {}\n\
                  #[cfg(test)]\nmod hooks;\n\
                  #[cfg(any(test, all(debug_assertions, feature = \"x\")))]\npub fn set_for_tests() {}\n\
                  #[cfg(unix)]\nfn plain() {}\n\
                  #[cfg(all(debug_assertions, feature = \"x\"))]\npub use hooks::stops;\n";
    let files = [
        fixture("crates/state/src/lib.rs", &[], &[], source),
        fixture("crates/other/src/lib.rs", &[], &[], source),
    ];
    assert_eq!(found(&files), [('g', 2), ('g', 8)]);
}

/// Rule (e) finds the hook of a call by the path that the call writes, through `crate`, `self`,
/// `super` and the `use` lines of its scopes, a glob too, so two hooks of one name in two modules
/// keep their own gates, and a call whose path reaches no hook is `unknown`. An item that a module
/// holds comes before a glob, and a glob reaches a name that its target holds or binds. A `use`
/// inside a function counts in that function alone, and a `use` that only a test builds, or a `use`
/// of a file of `tests/` or of a file that no `mod` line reaches, binds nothing. A name of twins
/// under two gates reaches both hooks and joins their gates. Breaks: the hooks found by their bare
/// name, which merges the gates of `a` and `b`; the path without the segments before `hooks`; the
/// `use` lines left out of the path; the globs left out; a glob before the items that the module
/// holds; the arm of `self` left out; a glob that reaches only the items of its target; the `use`
/// lines of a test kept; the files of `tests/` and the files that no walk reached kept; a `use` of
/// a function put in its module; one target for each name.
#[test]
fn rule_e_finds_the_hook_of_a_call_by_its_path() {
    let scanned = structure::scan("fn f() {\n    crate::x::hooks::stops::reached(1);\n}\n");
    assert_eq!(
        scanned.calls[0].path,
        ["crate", "x", "hooks", "stops", "reached"]
    );
    // A `use` that only a test builds does not hide the module `hooks` of `a`.
    let a = "#[cfg(test)]\nuse crate::b::hooks;\n\
             #[cfg(any(test, debug_assertions))]\nmod hooks {\n    pub fn reached() {}\n}\n\
             #[cfg(not(any(test, debug_assertions)))]\nmod hooks {\n    pub fn reached() {}\n}\n\
             fn put() {\n    hooks::reached();\n    self::hooks::reached();\n}\n";
    let b = "#[cfg(all(debug_assertions, feature = \"x\"))]\nmod hooks {\n    \
             pub fn reached() {}\n    #[cfg(feature = \"y\")]\n    pub mod stops {\n        \
             pub fn reached() {}\n    }\n}\n\
             #[cfg(not(all(debug_assertions, feature = \"x\")))]\nmod hooks {\n    \
             pub fn reached() {}\n}\n\
             fn keep() {\n    hooks::reached();\n}\n";
    let c = "use crate::b::hooks as b_hooks;\nuse crate::b::hooks::stops;\n\
             fn far() {\n    crate::a::hooks::reached();\n    \
             super::b::hooks::stops::reached();\n    b_hooks::reached();\n    \
             stops::reached();\n    hooks::reached();\n}\n\
             mod inner {\n    use super::super::a::hooks;\n    fn near() {\n        \
             hooks::reached();\n    }\n}\n";
    // A glob of a module `hooks` brings in a name that the module does not hold itself, here one
    // that the target of the glob binds by a `use` of its own.
    let d = "#[cfg(debug_assertions)]\nmod hooks {\n    pub mod sweep {\n        \
             pub mod inner {\n            pub fn listed() {}\n        }\n        \
             pub use inner::listed;\n    }\n    #[cfg(feature = \"z\")]\n    \
             pub mod other {\n        pub fn reached() {}\n    }\n    \
             pub use sweep::*;\n    pub use other::*;\n    \
             pub fn reached() {}\n}\n\
             fn sum() {\n    hooks::listed();\n    hooks::reached();\n}\n";
    // A `use` inside `f` counts in `f` alone, and twins under two gates bind one name.
    let e = "#[cfg(unix)]\nuse crate::a::hooks as twin;\n\
             #[cfg(not(unix))]\nuse crate::b::hooks as twin;\n\
             fn f() {\n    use crate::b::hooks;\n    hooks::reached();\n}\n\
             fn g() {\n    hooks::reached();\n}\n\
             fn h() {\n    twin::reached();\n}\n";
    // A file of `tests/` and a file that no `mod` line reaches have no module path: their names
    // would stand for the root of the crate, where `a` and `b` are.
    let mut test_tree = fixture("crates/state/tests/t.rs", &[], &[], "use other::a;\n");
    test_tree.test_tree = true;
    let files = [
        fixture("crates/state/src/a.rs", &["a"], &[], a),
        fixture("crates/state/src/b.rs", &["b"], &[], b),
        fixture("crates/state/src/c.rs", &["c"], &[], c),
        fixture("crates/state/src/d.rs", &["d"], &[], d),
        fixture("crates/state/src/e.rs", &["e"], &[], e),
        fixture("crates/state/src/stray.rs", &[], &[], "use other::b;\n"),
        test_tree,
    ];
    let calls: Vec<String> = rules::baseline(&files)
        .into_iter()
        .filter(|line| line.starts_with("call\t"))
        .collect();
    let of_a = "any(test, debug_assertions) | not(any(test, debug_assertions))";
    let of_b =
        "all(debug_assertions, feature = \"x\") | not(all(debug_assertions, feature = \"x\"))";
    let of_stops = "all(all(debug_assertions, feature = \"x\"), feature = \"y\")";
    let of_twins = "all(debug_assertions, feature = \"x\") | any(test, debug_assertions) | \
                    not(all(debug_assertions, feature = \"x\")) | not(any(test, debug_assertions))";
    let line = |file: &str, place: &str, hook: &str, gates: &str| {
        format!("call\tcrates/state/src/{file}\t{place}\t{hook}\t{gates}")
    };
    assert_eq!(
        calls,
        [
            line("a.rs", "put", "a::hooks::reached", of_a),
            line("a.rs", "put", "a::hooks::reached", of_a),
            line("b.rs", "keep", "b::hooks::reached", of_b),
            line("c.rs", "far", "a::hooks::reached", of_a),
            line("c.rs", "far", "b::hooks::reached", of_b),
            line("c.rs", "far", "b::hooks::stops::reached", of_stops),
            line("c.rs", "far", "b::hooks::stops::reached", of_stops),
            line("c.rs", "far", "c::hooks::reached", "unknown"),
            line("c.rs", "inner::near", "a::hooks::reached", of_a),
            line("d.rs", "sum", "d::hooks::reached", "debug_assertions"),
            line(
                "d.rs",
                "sum",
                "d::hooks::sweep::inner::listed",
                "debug_assertions"
            ),
            line("e.rs", "f", "b::hooks::reached", of_b),
            line("e.rs", "g", "e::hooks::reached", "unknown"),
            line(
                "e.rs",
                "h",
                "a::hooks::reached | b::hooks::reached",
                of_twins
            ),
        ]
    );
}

/// Each finding of the rules with its file and line, for a reader who moves a hook:
/// `cargo test -p tadoru --test hook_gates print_the_findings -- --ignored --nocapture`.
#[test]
#[ignore = "it prints the findings for a reader, and checks nothing"]
fn print_the_findings() {
    for finding in rules::findings(&structure::tree(&repository())) {
        println!(
            "({}) {}:{}: {}",
            finding.rule, finding.file, finding.line, finding.what
        );
    }
}

/// The baseline holds each finding by its rule, file, place and text, and the test reads it as a
/// multiset: a finding that comes where another goes in the same file fails, and so does a second
/// finding equal to one that it holds, and a gated statement of one function that takes the place
/// of another, by its head. A move of a finding inside its function keeps it. Breaks: the count of
/// each rule in each file, which the first two cases pass; the text of rule (b) with no head,
/// which the third passes.
#[test]
fn a_finding_that_comes_where_another_goes_differs_from_the_baseline() {
    let lines = |source: &str| rules::baseline(&[fixture("crates/x/src/lib.rs", &[], &[], source)]);
    let before = "fn a() {\n    #[cfg(test)]\n    crash();\n}\nfn b() {}\n";
    let after = "fn a() {}\nfn b() {\n    #[cfg(test)]\n    crash();\n}\n";
    let (new, gone) = rules::differences(&lines(after), &lines(before));
    assert_eq!((new.len(), gone.len()), (1, 1), "{new:?} {gone:?}");
    let twice = "fn a() {\n    #[cfg(test)]\n    crash();\n    #[cfg(test)]\n    crash();\n}\n\
                 fn b() {}\n";
    let (new, gone) = rules::differences(&lines(twice), &lines(before));
    assert_eq!((new.len(), gone.len()), (1, 0), "{new:?} {gone:?}");
    let swapped = "fn a() {\n    #[cfg(test)]\n    other();\n}\nfn b() {}\n";
    let (new, gone) = rules::differences(&lines(swapped), &lines(before));
    assert_eq!((new.len(), gone.len()), (1, 1), "{new:?} {gone:?}");
    let moved = "fn b() {}\nfn a() {\n    plain();\n    #[cfg(test)]\n    crash();\n}\n";
    assert_eq!(
        rules::differences(&lines(moved), &lines(before)),
        (Vec::new(), Vec::new())
    );
}

/// A `use` that names a part of a module `hooks`, in a group too, or the module under another
/// name, binds a name, and a call through it is a call into the hooks, so the rules (e) and (f)
/// read it. Such a `use` is a finding of rule (g), so production code calls `hooks::name(..)`,
/// unless it is a `pub use` that a release build leaves out; a glob through `hooks` is one even
/// then, and `use super::hooks;` hides nothing. Breaks: the scan without the names of the `use`
/// lines, which misses the calls of (f); the tree of a `use` read as one path, which misses the
/// grouped form and the other name; the globs left out of the refusal; every `pub use` let
/// through.
#[test]
fn a_call_through_a_use_of_hooks_is_a_call_into_the_hooks() {
    let source = "use hooks::stops;\nuse super::hooks::{free_of as room, Side};\n\
                  pub use hooks::kept;\nuse super::{Message, hooks::grouped};\n\
                  use super::hooks as h;\nuse super::hooks;\n\
                  use hooks::stops::*;\nuse super::{Message, hooks::*};\n\
                  #[cfg(all(debug_assertions, feature = \"x\"))]\npub use hooks::*;\n\
                  #[cfg(all(debug_assertions, feature = \"x\"))]\npub use hooks::gated;\n\
                  fn a() {\n    stops::reached(x.clone());\n    room(&path);\n    \
                  kept::stop(name.to_string());\n    other::stops::reached(x.clone());\n    \
                  grouped::at(x.clone());\n    h::stops::reached(x.clone());\n    \
                  hooks::fine(&x);\n}\n\
                  fn room(_: u8) {}\n\
                  #[cfg(test)]\nuse hooks::LISTED;\n";
    let files = [fixture("crates/state/src/lib.rs", &[], &[], source)];
    assert_eq!(
        found(&files),
        [
            ('g', 1),
            ('g', 2),
            ('g', 3),
            ('g', 4),
            ('g', 5),
            ('g', 7),
            ('g', 8),
            ('g', 10),
            ('f', 14),
            ('f', 16),
            ('f', 18),
            ('f', 19)
        ]
    );
}
