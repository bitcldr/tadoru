//! Each log event of a background task names its target. A task keeps the target of the path that
//! its module had in the binary, `tadoru::aname` for one, so the filters of `TADORU_LOG` and the
//! log ring still match the event after the module moves to another crate, whose default target
//! would be its own name. The scan reads each file of `crates/tasks/src/`, and each production file
//! of the modules of `KNOT` in `tadoru/src/`, whose constant is the path of the module there. It
//! refuses an event that names no target, an event whose target is not a constant of the file, and
//! a constant outside `tadoru::`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// The macros that make an event or a span.
const MACROS: [&str; 12] = [
    "trace!",
    "debug!",
    "info!",
    "warn!",
    "error!",
    "event!",
    "span!",
    "trace_span!",
    "debug_span!",
    "info_span!",
    "warn_span!",
    "error_span!",
];

/// The modules of the knot of the listeners: the listeners with their certificates and secrets,
/// the update check and the glue of ACME. Each is in `tadoru/src/` or in `crates/front/src/`, and
/// names the target of its path in the binary in either place, so a move changes no target.
const KNOT: [&str; 8] = [
    "listeners",
    "certificates",
    "self_signed",
    "secrets",
    "outbound_ways",
    "release_check",
    "renewal",
    "dns01_wait",
];

/// The crate folder `tadoru/`.
fn crate_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The production source of a file, line for line, with the lines of comments and of each inline
/// test module blank, so the line of an event stays its line in the file. An inline test module is
/// a `mod name {` block after a run of attributes that holds `#[cfg(test)]`, to the `}` at the indent
/// of its `mod` line. A declaration such as `#[cfg(test)] mod tests;` hides nothing: its file is a
/// file of tests, which the scans skip. An event of a test has the target of its test module and is
/// not a task event.
fn production_code(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut blank = vec![false; lines.len()];
    let mut at = 0;
    while at < lines.len() {
        if lines[at].trim() != "#[cfg(test)]" {
            at += 1;
            continue;
        }
        let Some(offset) = lines[at + 1..]
            .iter()
            .position(|line| !line.trim_start().starts_with("#["))
        else {
            break;
        };
        let open = at + 1 + offset;
        let line = lines[open];
        if !opens_inline_module(line.trim_start()) {
            at = open;
            continue;
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        let closing = format!("{indent}}}");
        let close = if line.trim_end().ends_with('}') {
            open
        } else {
            lines[open + 1..]
                .iter()
                .position(|line| line.trim_end() == closing)
                .map_or(lines.len() - 1, |offset| open + 1 + offset)
        };
        for skipped in &mut blank[at..=close] {
            *skipped = true;
        }
        at = close + 1;
    }
    let mut out = String::new();
    for (line, skipped) in lines.iter().zip(blank) {
        if !skipped && !line.trim_start().starts_with("//") {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Whether `line`, with its indent gone, opens an inline module: `mod name {`, after a `pub` or a
/// `pub(..)` if it has one.
fn opens_inline_module(line: &str) -> bool {
    let line = match line.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => rest
            .find(')')
            .map_or(rest, |end| &rest[end + 1..])
            .trim_start(),
        Some(rest) if rest.starts_with(' ') => rest.trim_start(),
        _ => line,
    };
    line.strip_prefix("mod ")
        .is_some_and(|rest| rest.contains('{'))
}

/// The value of the constant `TARGET` of the code, if it has one.
fn constant(code: &str) -> Option<&str> {
    let rest = code.split("const TARGET: &str = \"").nth(1)?;
    rest.split('"').next()
}

/// Every refusal for one file: its label and the text of its source. `expected` is the value that
/// the constant must have, where the path of the file fixes it.
fn refusals(label: &str, text: &str, expected: Option<&str>) -> Vec<String> {
    let code = production_code(text);
    let mut found = Vec::new();
    let value = constant(&code);
    let mut uses_constant = false;
    for name in MACROS {
        for (at, _) in code.match_indices(name) {
            let before = code[..at].chars().next_back();
            let named = before.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            let named = named || code[..at].ends_with("tracing::");
            let rest = code[at + name.len()..].trim_start();
            let Some(args) = rest.strip_prefix('(') else {
                continue;
            };
            if !named {
                continue;
            }
            let line = code[..at].matches('\n').count() + 1;
            let Some(target) = args.trim_start().strip_prefix("target:") else {
                found.push(format!("{label}:{line}: `{name}` names no target"));
                continue;
            };
            let target = target.split(',').next().unwrap_or("").trim();
            if target == "TARGET" {
                uses_constant = true;
            } else {
                found.push(format!(
                    "{label}:{line}: the target `{target}` is not the constant TARGET"
                ));
            }
        }
    }
    let instrumented = code.contains("#[instrument") || code.contains("#[tracing::instrument");
    if instrumented && !code.contains("target = TARGET") {
        found.push(format!(
            "{label}: an `instrument` attribute names no target"
        ));
    }
    match value {
        Some(value) if !value.starts_with("tadoru::") => {
            found.push(format!(
                "{label}: the target `{value}` is outside `tadoru::`"
            ));
        }
        Some(value) => {
            if expected.is_some_and(|expected| expected != value) {
                found.push(format!(
                    "{label}: the target `{value}` is not the module path `{}`",
                    expected.unwrap_or_default()
                ));
            }
        }
        None if uses_constant => {
            found.push(format!(
                "{label}: the constant TARGET is not a string literal"
            ));
        }
        None => {}
    }
    found
}

/// The module path that a file below `tadoru/src/` has in the binary.
fn module_path(file: &str) -> String {
    let path = file.strip_suffix(".rs").unwrap_or(file);
    format!("tadoru::{}", path.replace('/', "::"))
}

/// The source files below a folder.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn each_event_of_a_task_names_a_target_in_tadoru() {
    let mut found = Vec::new();
    let mut read = 0;
    let moved_root = crate_dir().join("../crates/tasks/src");
    let mut moved = Vec::new();
    sources(&moved_root, &mut moved);
    for path in moved {
        let text = fs::read_to_string(&path).unwrap();
        // A file of tests (by its folder or its name) holds no task event.
        let label = path.display().to_string();
        if label.contains("/tests") {
            continue;
        }
        read += 1;
        // A moved file keeps the path that it had below `tadoru/src/`, so its constant is the
        // module path of that place. The root of the crate was never a module of the binary.
        let relative = path
            .strip_prefix(&moved_root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let expected = (relative != "lib.rs").then(|| module_path(&relative));
        found.extend(refusals(&label, &text, expected.as_deref()));
    }
    assert!(read > 0, "no file of the crate `tasks` is there");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Each event of the production code of the knot names the constant `TARGET`, whose value is the
/// path of its module in the binary. The scan reads each module of `KNOT` where it is, and every
/// file of `crates/front/src/`, its root among them. Break: drop `target: TARGET` from an event of
/// `tadoru/src/secrets/routes.rs` or of `crates/front/src/release_check/task.rs`, or give its
/// constant another value, and this fails.
#[test]
fn each_event_of_the_knot_names_the_target_of_its_module() {
    let front = crate_dir().join("../crates/front/src");
    let mut found = Vec::new();
    let mut read = 0;
    for module in KNOT {
        let src = [crate_dir().join("src"), front.clone()]
            .into_iter()
            .find(|src| src.join(format!("{module}.rs")).is_file())
            .unwrap_or_else(|| panic!("the module {module} is in neither crate"));
        let mut paths = vec![src.join(format!("{module}.rs"))];
        sources(&src.join(module), &mut paths);
        for path in paths {
            let relative = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            // A file of tests, by its folder or its name, holds no event of the knot.
            if relative.contains("/tests") {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            read += 1;
            found.extend(refusals(&relative, &text, Some(&module_path(&relative))));
        }
    }
    let mut moved = Vec::new();
    sources(&front, &mut moved);
    for path in moved {
        let relative = path
            .strip_prefix(&front)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let module = relative.split(['/', '.']).next().unwrap_or_default();
        // The modules of `KNOT` are read above.
        if relative.contains("/tests") || KNOT.contains(&module) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        read += 1;
        // The root was never a module of the binary, so its constant has no path to match.
        let expected = (relative != "lib.rs").then(|| module_path(&relative));
        found.extend(refusals(&relative, &text, expected.as_deref()));
    }
    assert!(read >= KNOT.len(), "read {read} files of the knot");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn an_event_without_a_target_fails_the_scan() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("task_targets");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("silent.rs");
    fs::write(
        &path,
        "const TARGET: &str = \"tadoru::silent\";\nfn run() {\n    tracing::warn!(target: TARGET, \"named\");\n    tracing::info!(\"names no target\");\n}\n",
    )
    .unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let found = refusals("silent.rs", &text, Some("tadoru::silent"));
    fs::remove_file(&path).unwrap();
    assert_eq!(found, ["silent.rs:4: `info!` names no target"]);
}

#[test]
fn a_target_outside_tadoru_fails_the_scan() {
    let outside = "const TARGET: &str = \"tasks::silent\";\nfn run() { tracing::warn!(target: TARGET, \"x\"); }\n";
    let found = refusals("outside.rs", outside, None);
    assert_eq!(
        found,
        ["outside.rs: the target `tasks::silent` is outside `tadoru::`"]
    );
    let literal = "fn run() { tracing::warn!(target: \"tasks::x\", \"x\"); }\n";
    let found = refusals("literal.rs", literal, None);
    assert_eq!(found.len(), 1, "{found:?}");
    let drift = "const TARGET: &str = \"tadoru::other\";\nfn run() { tracing::warn!(target: TARGET, \"x\"); }\n";
    let found = refusals("drift.rs", drift, Some("tadoru::drift"));
    assert_eq!(found.len(), 1, "{found:?}");
}

/// A test module that a file declares above an event hides nothing below it: the event that names
/// no target is still refused. Break: stop the scan at the declaration `#[cfg(test)] mod tests;`.
#[test]
fn a_test_module_declared_above_an_event_hides_nothing() {
    let text = "const TARGET: &str = \"tadoru::a\";\n#[cfg(test)]\nmod tests;\nfn run() { tracing::warn!(\"names no target\"); }\n";
    let found = refusals("a.rs", text, Some("tadoru::a"));
    assert_eq!(found, ["a.rs:4: `warn!` names no target"]);
}

/// The scan skips an inline test module, also one behind `pub(crate)` or `pub(super)`, and reads on
/// after its closing brace. Break: stop at the first inline test module.
#[test]
fn an_event_after_an_inline_test_module_is_read() {
    for visibility in ["", "pub ", "pub(crate) ", "pub(super) "] {
        let text = format!(
            "const TARGET: &str = \"tadoru::a\";\n#[cfg(test)]\n#[allow(dead_code)]\n{visibility}mod tests {{\n    fn t() {{ tracing::warn!(\"in a test\"); }}\n}}\nfn run() {{ tracing::info!(\"after\"); }}\n"
        );
        let found = refusals("a.rs", &text, Some("tadoru::a"));
        assert_eq!(found, ["a.rs:7: `info!` names no target"], "{visibility}");
    }
}

#[test]
fn an_event_of_an_inline_test_module_is_not_a_task_event() {
    let text = "const TARGET: &str = \"tadoru::a\";\nfn run() { tracing::warn!(target: TARGET, \"x\"); }\n#[cfg(test)]\nmod tests {\n    fn t() { tracing::warn!(\"in a test\"); }\n}\n";
    assert!(refusals("a.rs", text, Some("tadoru::a")).is_empty());
}
