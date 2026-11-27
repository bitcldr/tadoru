//! Each event of the query log names its target, so a move of a module keeps the target that
//! `manual/server/observability.md` names, and the filters of `TADORU_LOG` that name `state` still cover the
//! query log. The test reads the files of the module by their place under `src/`, which a move of
//! the module to another crate keeps.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The levels of an event of `tracing`.
const LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// The directory `src/` of the crate.
fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every Rust file under `src/`.
fn files() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![src()];
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The part of `path` after its last directory `src`, such as `room/redaction.rs`.
fn under_src(path: &Path) -> PathBuf {
    let parts: Vec<_> = path.components().collect();
    match parts.iter().rposition(|part| part.as_os_str() == "src") {
        Some(at) => parts[at + 1..].iter().collect(),
        None => path.to_path_buf(),
    }
}

/// Whether the whole file is a file of tests, by its name or a directory under `src/`. The part of
/// `path` up to `src/` is not read, so a checkout under a directory named `tests` is no test.
fn only_tests(path: &Path) -> bool {
    let inside = under_src(path);
    let name = inside.file_name().unwrap().to_string_lossy();
    name.ends_with("_tests.rs")
        || name == "tests.rs"
        || inside.components().any(|part| part.as_os_str() == "tests")
}

/// The files under `src/` that were parts of `src/lib.rs`, which keep its target, so that a line of the
/// query log keeps the target that an operator reads and filters on. Each one must be there.
const SPLIT_OF_LIB: &[&str] = &["prune/rows.rs", "writer.rs", "writer/opening.rs"];

/// The target of the events of a file: `state::telemetry` for `src/lib.rs` and for its parts in
/// [`SPLIT_OF_LIB`], and else `state::telemetry::` and its path under `src/`, its directories joined
/// by `::`, such as `state::telemetry::room::redaction`. That is the module path that the file had
/// in `state`, which the moves of the module keep as its target, and not its module path in this
/// crate.
fn target_of(path: &Path) -> String {
    let module = under_src(path).with_extension("");
    if module == Path::new("lib")
        || SPLIT_OF_LIB
            .iter()
            .any(|part| module == Path::new(part).with_extension(""))
    {
        return "state::telemetry".to_owned();
    }
    let parts: Vec<_> = module
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    format!("state::telemetry::{}", parts.join("::"))
}

/// The byte after the bracket that closes the one at `open`, or the end of `text`.
fn after_closing(text: &str, open: usize, opening: u8, closing: u8) -> usize {
    let mut depth = 0usize;
    for (at, byte) in text.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        } else if byte == closing {
            depth -= 1;
            if depth == 0 {
                return at + 1;
            }
        }
    }
    text.len()
}

/// The byte ranges of the items behind `#[cfg(test)]` or `#[cfg(all(test, ...))]`: a module, a
/// function, an `impl`, a type. An attribute on a statement or a field marks no item here, so an
/// event beside it counts as production.
fn test_items(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    // Built from parts, so that `tadoru/tests/hook_gates.rs`, which reads each `cfg` of the
    // sources, does not take a pattern for an attribute.
    for pattern in [
        concat!("#[", "cfg", "(test)]"),
        concat!("#[", "cfg", "(all(test,"),
    ] {
        for (start, _) in text.match_indices(pattern) {
            let mut at = after_closing(text, start + 1, b'[', b']');
            loop {
                let rest = &text[at..];
                let trimmed = rest.trim_start();
                at += rest.len() - trimmed.len();
                if trimmed.starts_with("#[") {
                    at = after_closing(text, at + 1, b'[', b']');
                } else if trimmed.starts_with("//") {
                    at += trimmed.find('\n').map_or(trimmed.len(), |end| end + 1);
                } else {
                    break;
                }
            }
            let mut item = &text[at..];
            if item.starts_with("pub(") {
                item = item.split_once(") ").map_or(item, |(_, rest)| rest);
            }
            item = item.strip_prefix("pub ").unwrap_or(item);
            let is_item = ["mod ", "fn ", "impl", "struct ", "enum ", "const fn "]
                .iter()
                .any(|keyword| item.starts_with(keyword));
            if !is_item {
                continue;
            }
            let Some(body) = text[at..].find(['{', ';']).map(|offset| at + offset) else {
                continue;
            };
            let end = match text.as_bytes()[body] {
                b';' => body + 1,
                _ => after_closing(text, body, b'{', b'}'),
            };
            ranges.push((start, end));
        }
    }
    ranges
}

/// The events outside the tests of `text`, each with its line and whether it names a target first.
fn events(text: &str, whole_file_is_tests: bool) -> Vec<(usize, bool)> {
    if whole_file_is_tests {
        return Vec::new();
    }
    let tests = test_items(text);
    let mut found = Vec::new();
    for level in LEVELS {
        let call = format!("tracing::{level}!(");
        for (start, _) in text.match_indices(&call) {
            if tests.iter().any(|(from, to)| (*from..*to).contains(&start)) {
                continue;
            }
            let named = text[start + call.len()..]
                .trim_start()
                .starts_with("target: TARGET,");
            let line = text[..start].matches('\n').count() + 1;
            found.push((line, named));
        }
    }
    found.sort_unstable();
    found
}

/// The values of each `const TARGET: &str = "...";` of `text`.
fn targets(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("const TARGET: &str = \"")?
                .strip_suffix("\";")
                .map(str::to_owned)
        })
        .collect()
}

/// Each event of the query log outside its tests names `target: TARGET`, and the `TARGET` of its
/// file is the target that its path gives. Break: drop `target: TARGET,` from one event, or swap the
/// constants of two files, and this fails.
#[test]
fn each_event_of_the_query_log_names_its_target() {
    let mut named = 0;
    for part in SPLIT_OF_LIB {
        assert!(src().join(part).is_file(), "{part} of SPLIT_OF_LIB is gone");
    }
    let mut problems = Vec::new();
    for path in files() {
        let text = std::fs::read_to_string(&path).unwrap();
        let found = events(&text, only_tests(&path));
        let shown = path.display();
        for (line, has_target) in &found {
            match has_target {
                true => named += 1,
                false => problems.push(format!("{shown}:{line} names no target")),
            }
        }
        let values = targets(&text);
        let expected = target_of(&path);
        match (found.is_empty(), values.as_slice()) {
            (true, []) => {}
            (false, [value]) if *value == expected => {}
            (_, values) => problems.push(format!(
                "{shown}: TARGET is {values:?}, and its path gives {expected}"
            )),
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    // About a hundred events today. The floor only stops a scan that reads nothing.
    assert!(named > 50, "the scan found {named} events");
}

/// The scan finds an event of production that names no target, and leaves alone an event in a
/// module of tests, in a function of tests, and one that names its target. Break: an event inside
/// `#[cfg(test)] mod` counted as production, and the second assertion fails.
#[test]
fn the_scan_tells_an_event_of_production_from_one_of_a_test() {
    let text = "const TARGET: &str = \"state::telemetry::x\";\n\
        fn a() {\n    tracing::warn!(\"no target\");\n}\n\
        fn b() {\n    tracing::info!(\n        target: TARGET,\n        \"named\"\n    );\n}\n\
        #[CFG(test)]\nmod tests {\n    fn c() {\n        tracing::warn!(\"in a test\");\n    }\n}\n\
        #[CFG(all(test, target_os = \"linux\"))]\n/// A helper.\nfn d() {\n    tracing::error!(\"in a test too\");\n}\n\
        fn e() {\n    #[CFG(test)]\n    let x = 1;\n    tracing::debug!(\"beside a statement of a test\");\n}\n";
    // The fixture writes `CFG` for the attribute, for the reason above.
    let text = &text.replace("CFG", "cfg");
    assert_eq!(
        events(text, false),
        vec![(3, false), (6, true), (25, false)]
    );
    assert_eq!(events(text, true), Vec::new());
    assert_eq!(targets(text), vec!["state::telemetry::x".to_owned()]);
    let src = src();
    assert!(only_tests(&src.join("live_tests.rs")));
    assert!(only_tests(&src.join("page/tests.rs")));
    assert!(!only_tests(&src.join("placing.rs")));
    let elsewhere = Path::new("/home/tests/tadoru/crates/query-log/src/placing.rs");
    assert!(!only_tests(elsewhere), "a directory above src/ named tests");
    assert_eq!(target_of(elsewhere), "state::telemetry::placing");
    assert_eq!(
        target_of(&src.join("placing.rs")),
        "state::telemetry::placing"
    );
    assert_eq!(target_of(&src.join("lib.rs")), "state::telemetry");
    for part in SPLIT_OF_LIB {
        assert_eq!(target_of(&src.join(part)), "state::telemetry");
    }
    assert_eq!(
        target_of(&src.join("room/redaction.rs")),
        "state::telemetry::room::redaction"
    );
}
