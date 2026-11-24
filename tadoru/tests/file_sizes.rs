//! No source file of the server grows past two bars, and the files that pass a bar today only shrink.
//!
//! The bars:
//!
//! 1. A file of `crates/*/src` or `tadoru/src` holds at most `PRODUCTION_BAR` production lines.
//! 2. An inline test module of a library crate (a crate under `crates/`) holds at most
//!    `TEST_BAR` lines. The binary `tadoru` has no crate above it, so its inline tests have no bar.
//!
//! How the lines are counted:
//!
//! - A line is one line of the file, as `str::lines` reads it. A comment and a blank line count.
//! - An inline test module is a block at column 0 that starts with a run of attribute lines, one of
//!   which is `#[cfg(test)]`, then `mod name {`, and ends at the first line that is `}` at column 0.
//!   Its size is the number of lines from the first attribute line to that closing line.
//! - The production lines of a file are its lines minus the lines of all its inline test modules.
//! - A test attribute is `#[cfg(test)]` or `#[cfg(all(test, ...))]`. A `cfg(any(test, ...))` module is
//!   production code and does not count.
//! - A file that only a test builds is left out: a module declared as `mod name;` or
//!   `#[path = "..."] mod name;` behind a test attribute (a `tests.rs`, a `..._tests.rs`), a module
//!   declared in the body of a column-0 `#[cfg(test)] mod name { }` block, and every file under the
//!   folder of such a module. A `#[path]` value is read with `.` and `..` resolved.
//! - The bar of 1,000 lines holds for each inline test module of a file. A listed file may keep one
//!   module up to its ceiling, which is its largest module of today. Every other module of it holds
//!   to the bar.
//! - The count is the one of `wc -l`: one line fewer per file than a split on `\n`, which counts
//!   the empty piece after the last newline.
//!
//! A file that passes a bar today is named in `PRODUCTION` or in `TESTS`, with its size of today as
//! its ceiling. The guard fails where:
//!
//! - a file passes a bar and is not listed, or is listed and passes its ceiling: the file grew;
//! - a listed file is at or under the bar, or is gone: the entry is stale and goes out of the list.
//!
//! So the list only shrinks. A new large file is split or has its tests moved out, and no entry is
//! added for it. When a split lowers a file, the entry of that file can take the lower ceiling.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The most production lines that a file holds.
const PRODUCTION_BAR: usize = 3_000;

/// The most lines that an inline test module of a library crate holds.
const TEST_BAR: usize = 1_000;

/// The files that pass the production bar, each with its production lines of today as its ceiling.
const PRODUCTION: &[(&str, usize)] = &[
    ("crates/api/src/routes.rs", 8750),
    ("crates/blocklist-sources/src/refresh.rs", 3087),
    ("crates/config/src/command.rs", 8525),
    ("crates/config/src/command/updates.rs", 5638),
    ("crates/config/src/server.rs", 3055),
    ("crates/pipeline/src/lib.rs", 14499),
    ("crates/query-log/src/lib.rs", 7584),
    ("crates/resolver/src/iterate.rs", 4530),
    ("crates/state/src/backup.rs", 3297),
    ("crates/zone/src/lib.rs", 4393),
    ("tadoru/src/cli.rs", 9092),
    ("tadoru/src/main.rs", 4125),
];

/// The files of library crates with an inline test module over the test bar, each with the lines
/// of its largest inline test module of today as its ceiling.
const TESTS: &[(&str, usize)] = &[
    ("crates/acme/src/order.rs", 1135),
    ("crates/acme/src/run.rs", 1161),
    ("crates/acme/src/task.rs", 1325),
    ("crates/api/src/dry_run.rs", 1208),
    ("crates/api/src/guard.rs", 1177),
    ("crates/api/src/routes.rs", 9838),
    ("crates/api/src/setting_rules.rs", 1144),
    ("crates/api/src/tcp.rs", 1190),
    ("crates/api/src/zone_changes.rs", 2652),
    ("crates/api/src/zone_import.rs", 1052),
    ("crates/api/src/zones.rs", 1740),
    ("crates/blocklist-sources/src/fetch.rs", 1167),
    ("crates/blocklist-sources/src/refresh.rs", 4109),
    ("crates/cache/src/lib.rs", 6971),
    ("crates/config/src/blocking.rs", 1467),
    ("crates/config/src/clients.rs", 1034),
    ("crates/config/src/command.rs", 7271),
    ("crates/config/src/command/acme.rs", 1059),
    ("crates/config/src/command/record_submit.rs", 4064),
    (
        "crates/config/src/command/record_submit/settle/owed.rs",
        1406,
    ),
    ("crates/config/src/command/view.rs", 1092),
    ("crates/config/src/cross_file.rs", 2599),
    ("crates/config/src/generation.rs", 1896),
    ("crates/config/src/node.rs", 3400),
    ("crates/config/src/rules.rs", 1095),
    ("crates/config/src/server.rs", 2287),
    ("crates/config/src/watcher.rs", 3715),
    ("crates/config/src/zones.rs", 3049),
    ("crates/dns-proto/src/message.rs", 2158),
    ("crates/dns-proto/src/rdata.rs", 1310),
    ("crates/dns-proto/src/text.rs", 1467),
    ("crates/pipeline/src/rate.rs", 3515),
    ("crates/pipeline/src/update.rs", 1846),
    ("crates/query-log/src/lib.rs", 3117),
    ("crates/resolver/src/anchors.rs", 1182),
    ("crates/resolver/src/assemble.rs", 1887),
    ("crates/resolver/src/cacheable.rs", 1112),
    ("crates/resolver/src/chain.rs", 1223),
    ("crates/resolver/src/chase.rs", 3422),
    ("crates/resolver/src/client.rs", 2897),
    ("crates/resolver/src/delegations.rs", 1275),
    ("crates/resolver/src/denial.rs", 1222),
    ("crates/resolver/src/doq.rs", 1165),
    ("crates/resolver/src/dot.rs", 2478),
    ("crates/resolver/src/iterate.rs", 9118),
    ("crates/resolver/src/resolution.rs", 3127),
    ("crates/resolver/src/resolution/race.rs", 1621),
    ("crates/resolver/src/step.rs", 2488),
    ("crates/server/src/doq.rs", 1300),
    ("crates/server/src/http3.rs", 1026),
    ("crates/server/src/https.rs", 2566),
    ("crates/server/src/tcp.rs", 2378),
    ("crates/state/src/auth.rs", 1480),
    ("crates/state/src/backup.rs", 2589),
    ("crates/state/src/control.rs", 2834),
    ("crates/state/src/control/record_changes/settle.rs", 1278),
    ("crates/state/src/control/record_changes/stored.rs", 1007),
    ("crates/zone/src/document.rs", 1963),
    ("crates/zone/src/journal.rs", 2971),
    ("crates/zone/src/lib.rs", 4879),
    ("crates/zone/src/master.rs", 2739),
    ("crates/zone/src/update.rs", 2439),
];

/// The repository root, one folder above the crate `tadoru`.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate tadoru has a parent folder")
        .to_path_buf()
}

/// The sizes of one source file.
#[derive(Debug, PartialEq, Eq)]
struct Measure {
    /// The lines outside every inline test module.
    production: usize,
    /// The lines of each inline test module, in file order.
    modules: Vec<usize>,
}

/// The attribute lines of a block that starts at `from`, as the index after its last line.
fn attributes_end(lines: &[&str], from: usize) -> usize {
    let mut end = from;
    while end < lines.len() && lines[end].starts_with("#[") {
        end += 1;
    }
    end
}

/// Whether `line` opens an inline module: `mod name {`, with a visibility before it.
fn opens_module(line: &str) -> bool {
    opened_name(line).is_some()
}

/// The name of the module that `line` opens with a body, if it does.
fn opened_name(line: &str) -> Option<&str> {
    let rest = strip_visibility(line).strip_prefix("mod ")?;
    let name = rest.strip_suffix(" {")?;
    is_name(name).then_some(name)
}

/// Whether an attribute line puts its item behind a test build alone: `#[cfg(test)]` or
/// `#[cfg(all(test, ...))]`, never `any(test, ...)`.
fn is_test_cfg(line: &str) -> bool {
    let line = line.trim_start();
    line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,")
}

/// The attribute lines right above line `at`.
fn attributes_above<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut i = at;
    while i > 0 && lines[i - 1].trim_start().starts_with("#[") {
        i -= 1;
        found.push(lines[i]);
    }
    found
}

/// `path` with `.` and `..` resolved.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// `line` without a leading `pub` or `pub(...)`.
fn strip_visibility(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("pub") else {
        return line;
    };
    if let Some(inner) = rest.strip_prefix('(') {
        return inner.split_once(") ").map_or(line, |(_, after)| after);
    }
    rest.strip_prefix(' ').unwrap_or(line)
}

/// Whether `name` is a plain module name.
fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The sizes of the file with this text.
fn measure(text: &str) -> Measure {
    let lines: Vec<&str> = text.lines().collect();
    let mut modules = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].starts_with("#[") {
            i += 1;
            continue;
        }
        let end = attributes_end(&lines, i);
        let cfg_test = lines[i..end].iter().any(|l| is_test_cfg(l));
        if cfg_test && end < lines.len() && opens_module(lines[end]) {
            let close = (end + 1..lines.len()).find(|&k| lines[k] == "}");
            // A module that never closes runs to the end of the file.
            let last = close.unwrap_or(lines.len() - 1);
            modules.push(last - i + 1);
            i = last + 1;
        } else {
            i = end;
        }
    }
    let tests: usize = modules.iter().sum();
    Measure {
        production: lines.len() - tests,
        modules,
    }
}

/// Adds to `found` the file that the module `name` names, from the folder `dir` of its parent, or the
/// file of its `#[path]` value, which is read from `path_dir`.
fn resolve(
    known: &BTreeSet<&str>,
    found: &mut BTreeSet<String>,
    dir: &str,
    path_dir: &str,
    name: &str,
    attributes: &[&str],
) {
    let path_attribute = attributes.iter().find_map(|a| {
        a.trim_start()
            .strip_prefix("#[path = \"")?
            .strip_suffix("\"]")
    });
    let candidates = match path_attribute {
        Some(p) => vec![normalize(&format!("{path_dir}/{p}"))],
        None => vec![format!("{dir}/{name}.rs"), format!("{dir}/{name}/mod.rs")],
    };
    for candidate in candidates {
        if known.contains(candidate.as_str()) {
            found.insert(candidate);
        }
    }
}

/// The files that only a test builds, as paths relative to the root, from the files and their text.
fn test_only(files: &[(String, String)]) -> BTreeSet<String> {
    let known: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let mut found = BTreeSet::new();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        let base = if matches!(file, "lib.rs" | "main.rs" | "mod.rs") {
            folder.to_string()
        } else {
            format!("{folder}/{stem}")
        };
        // The folder of the column-0 test module that the scan is inside, if any.
        let mut inside: Option<String> = None;
        for (i, line) in lines.iter().enumerate() {
            if let Some(dir) = &inside {
                if *line == "}" {
                    inside = None;
                } else if let Some(name) = declared_name(line.trim_start()) {
                    resolve(
                        &known,
                        &mut found,
                        dir,
                        dir,
                        name,
                        &attributes_above(&lines, i),
                    );
                }
                continue;
            }
            if line.starts_with(' ') || line.starts_with('#') {
                continue;
            }
            let attributes = attributes_above(&lines, i);
            if !attributes.iter().any(|a| is_test_cfg(a)) {
                continue;
            }
            if let Some(name) = declared_name(line) {
                resolve(&known, &mut found, &base, folder, name, &attributes);
            } else if let Some(name) = opened_name(line) {
                let dir = format!("{base}/{name}");
                // Every file under the folder of an inline test module is read by that module,
                // at any depth of nested blocks.
                let prefix = format!("{dir}/");
                found.extend(
                    known
                        .iter()
                        .filter(|k| k.starts_with(&prefix))
                        .map(|k| (*k).to_string()),
                );
                inside = Some(dir);
            }
        }
    }
    // Everything under the folder of a test-only module is test-only too.
    let mut all = found.clone();
    for path in &found {
        let folder = match path.strip_suffix("/mod.rs") {
            Some(folder) => folder.to_string(),
            None => path.strip_suffix(".rs").unwrap_or(path).to_string(),
        };
        let prefix = format!("{folder}/");
        all.extend(
            known
                .iter()
                .filter(|k| k.starts_with(&prefix))
                .map(|k| (*k).to_string()),
        );
    }
    all
}

/// The name of the module that `line` declares without a body (`mod name;`), if it does.
fn declared_name(line: &str) -> Option<&str> {
    let name = strip_visibility(line)
        .strip_prefix("mod ")?
        .strip_suffix(';')?;
    is_name(name).then_some(name)
}

/// Every Rust file of `crates/*/src` and `tadoru/src` under `top`, as the path relative to `top`
/// (with `/`) and its text, in path order.
fn source_files(top: &Path) -> Vec<(String, String)> {
    let mut roots = vec![top.join("tadoru/src")];
    if let Ok(crates) = fs::read_dir(top.join("crates")) {
        for entry in crates {
            roots.push(
                entry
                    .expect("a crate folder is readable")
                    .path()
                    .join("src"),
            );
        }
    }
    let mut found = Vec::new();
    for root in roots {
        walk(top, &root, &mut found);
    }
    found.sort();
    found
}

/// Adds each `.rs` file under `folder` to `found`.
fn walk(top: &Path, folder: &Path, found: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("a source folder is readable").path();
        if path.is_dir() {
            walk(top, &path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let relative = path
                .strip_prefix(top)
                .expect("a file lies under the root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).expect("a source file is UTF-8");
            found.push((relative, text));
        }
    }
}

/// The measures of each counted file: its production lines, and for a library crate the lines of
/// each inline test module.
struct Counted {
    path: String,
    production: usize,
    test_modules: Option<Vec<usize>>,
}

/// Measures every file that a build of the production code reads.
fn count(files: &[(String, String)]) -> Vec<Counted> {
    let skipped = test_only(files);
    files
        .iter()
        .filter(|(path, _)| !skipped.contains(path))
        .map(|(path, text)| {
            let measure = measure(text);
            Counted {
                path: path.clone(),
                production: measure.production,
                test_modules: path.starts_with("crates/").then_some(measure.modules),
            }
        })
        .collect()
}

/// One bar: its name, the lines of each file that it counts, its limit, its list, and what to do.
struct Bar<'a> {
    what: &'a str,
    limit: usize,
    list: &'a [(&'a str, usize)],
    advice: fn(&str) -> String,
}

/// The problems of one bar over the sizes `(path, lines)`.
fn judge(bar: &Bar<'_>, sizes: &[(&str, usize)]) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, lines) in sizes {
        let ceiling = bar.list.iter().find(|(p, _)| p == path).map(|(_, c)| *c);
        match ceiling {
            None if *lines > bar.limit => problems.push(format!(
                "{path} holds {lines} {what}, {over} over the bar of {limit}. {advice} \
                 Do not add the file to the list: the list only shrinks.",
                what = bar.what,
                over = lines - bar.limit,
                limit = bar.limit,
                advice = (bar.advice)(path),
            )),
            Some(ceiling) if *lines > ceiling => problems.push(format!(
                "{path} holds {lines} {what}, {over} over its ceiling of {ceiling} (the bar is {limit}). \
                 {advice}",
                what = bar.what,
                over = lines - ceiling,
                limit = bar.limit,
                advice = (bar.advice)(path),
            )),
            Some(ceiling) if *lines <= bar.limit => problems.push(format!(
                "{path} holds {lines} {what}, at or under the bar of {limit}, but the list still gives \
                 it a ceiling of {ceiling}. Remove its entry from the list.",
                what = bar.what,
                limit = bar.limit,
            )),
            _ => {}
        }
    }
    for (path, ceiling) in bar.list {
        if !sizes.iter().any(|(p, _)| p == path) {
            problems.push(format!(
                "the list names {path} with a ceiling of {ceiling} {what}, but the file is not counted \
                 (it is gone, moved, or only a test builds it). Remove its entry from the list.",
                what = bar.what,
            ));
        }
    }
    problems
}

/// What to do about a file with a production bar problem.
fn split_advice(_path: &str) -> String {
    "Split the file into modules, each in a file of its own.".to_string()
}

/// The file that `mod tests;` of the file at `path` names.
fn tests_file(path: &str) -> String {
    let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(file, "lib.rs" | "main.rs" | "mod.rs") {
        format!("{folder}/tests.rs")
    } else {
        format!(
            "{folder}/{}/tests.rs",
            file.strip_suffix(".rs").unwrap_or(file)
        )
    }
}

/// What to do about a file with a test bar problem.
fn move_advice(path: &str) -> String {
    format!(
        "Move the tests of the module to a file of its own: declare `#[cfg(test)] mod tests;` in \
         the file and put the body in `{}`, or split the module by topic.",
        tests_file(path)
    )
}

/// The problems of both bars over the counted files, with these lists.
fn problems(
    counted: &[Counted],
    production: &[(&str, usize)],
    tests: &[(&str, usize)],
) -> Vec<String> {
    let production_sizes: Vec<(&str, usize)> = counted
        .iter()
        .map(|c| (c.path.as_str(), c.production))
        .collect();
    let test_sizes: Vec<(&str, usize)> = counted
        .iter()
        .filter_map(|c| {
            let modules = c.test_modules.as_ref()?;
            Some((c.path.as_str(), modules.iter().copied().max().unwrap_or(0)))
        })
        .collect();
    let mut found = judge(
        &Bar {
            what: "production lines",
            limit: PRODUCTION_BAR,
            list: production,
            advice: split_advice,
        },
        &production_sizes,
    );
    found.extend(judge(
        &Bar {
            what: "lines in its largest inline test module",
            limit: TEST_BAR,
            list: tests,
            advice: move_advice,
        },
        &test_sizes,
    ));
    // The ceiling of a file holds its largest module. Each other module holds to the bar.
    for c in counted {
        let Some(modules) = &c.test_modules else {
            continue;
        };
        let largest = modules.iter().copied().max().unwrap_or(0);
        let mut skipped_largest = false;
        for &lines in modules {
            if lines == largest && !skipped_largest {
                skipped_largest = true;
            } else if lines > TEST_BAR {
                found.push(format!(
                    "{path} holds another inline test module of {lines} lines, {over} over the bar of \
                     {TEST_BAR}. {advice} A ceiling holds only the largest module of a file.",
                    path = c.path,
                    over = lines - TEST_BAR,
                    advice = move_advice(&c.path),
                ));
            }
        }
    }
    found
}

#[test]
fn no_file_passes_a_bar_or_its_ceiling() {
    let files = source_files(&root());
    assert!(
        files.len() > 100,
        "the scan found only {} source files: the walk is broken",
        files.len()
    );
    let found = problems(&count(&files), PRODUCTION, TESTS);
    assert!(found.is_empty(), "\n{}\n", found.join("\n"));
}

#[test]
fn the_lists_are_sorted_and_name_each_file_once() {
    for (name, list) in [("PRODUCTION", PRODUCTION), ("TESTS", TESTS)] {
        let paths: Vec<&str> = list.iter().map(|(p, _)| *p).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            paths, sorted,
            "{name} is sorted by path and names no file twice"
        );
    }
}

/// A scratch tree under the build folder of the tests, removed when it drops.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("file_sizes_{name}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("the scratch folder is made");
        Self(path)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("a file has a folder")).expect("folders are made");
        fs::write(path, text).expect("the file is written");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `count` lines of filler.
fn filler(count: usize) -> String {
    "// filler\n".repeat(count)
}

/// An inline test module of `count` lines in all, attribute and closing brace included.
fn test_module(count: usize) -> String {
    let body = count - 3;
    format!(
        "#[cfg(test)]\nmod tests {{\n{}}}\n",
        "    // test\n".repeat(body)
    )
}

fn problems_of(
    scratch: &Scratch,
    production: &[(&str, usize)],
    tests: &[(&str, usize)],
) -> Vec<String> {
    problems(&count(&source_files(&scratch.0)), production, tests)
}

#[test]
fn a_file_over_the_production_bar_fails_and_says_what_to_do() {
    let scratch = Scratch::new("production_over");
    scratch.write("tadoru/src/big.rs", &filler(PRODUCTION_BAR + 5));
    scratch.write("crates/demo/src/small.rs", &filler(PRODUCTION_BAR));
    let found = problems_of(&scratch, &[], &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("tadoru/src/big.rs holds 3005 production lines, 5 over the bar of 3000"),
        "{found:?}"
    );
    assert!(found[0].contains("Split the file"), "{found:?}");
}

#[test]
fn a_library_test_module_over_the_test_bar_fails_and_says_what_to_do() {
    let scratch = Scratch::new("tests_over");
    let text = format!("{}{}", filler(10), test_module(TEST_BAR + 7));
    scratch.write("crates/demo/src/lib.rs", &text);
    scratch.write("crates/demo/src/fits.rs", &test_module(TEST_BAR));
    let found = problems_of(&scratch, &[], &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("crates/demo/src/lib.rs holds 1007 lines in its largest inline test module, 7 over the bar of 1000"),
        "{found:?}"
    );
    assert!(found[0].contains("Move the tests"), "{found:?}");
}

#[test]
fn the_inline_tests_of_the_binary_have_no_bar() {
    let scratch = Scratch::new("binary_tests");
    scratch.write(
        "tadoru/src/main.rs",
        &format!("{}{}", filler(10), test_module(5_000)),
    );
    assert_eq!(problems_of(&scratch, &[], &[]), Vec::<String>::new());
}

#[test]
fn a_listed_file_at_its_ceiling_passes_and_over_it_fails() {
    let scratch = Scratch::new("ceiling");
    scratch.write(
        "crates/demo/src/lib.rs",
        &format!("{}{}", filler(3_100), test_module(1_200)),
    );
    let production = [("crates/demo/src/lib.rs", 3_100)];
    let tests = [("crates/demo/src/lib.rs", 1_200)];
    assert_eq!(
        problems_of(&scratch, &production, &tests),
        Vec::<String>::new()
    );

    let found = problems_of(&scratch, &[("crates/demo/src/lib.rs", 3_099)], &tests);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("1 over its ceiling of 3099"), "{found:?}");

    let found = problems_of(&scratch, &production, &[("crates/demo/src/lib.rs", 1_199)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("1 over its ceiling of 1199"), "{found:?}");
}

#[test]
fn an_entry_of_a_file_under_the_bar_or_of_no_file_fails() {
    let scratch = Scratch::new("stale");
    scratch.write(
        "crates/demo/src/lib.rs",
        &format!("{}{}", filler(100), test_module(50)),
    );
    let found = problems_of(
        &scratch,
        &[
            ("crates/demo/src/lib.rs", 3_100),
            ("crates/demo/src/gone.rs", 3_200),
        ],
        &[("crates/demo/src/lib.rs", 1_100)],
    );
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found
            .iter()
            .any(|f| f.contains("lib.rs holds 100 production lines")
                && f.contains("Remove its entry")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("lib.rs holds 50 lines") && f.contains("Remove its entry")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("gone.rs") && f.contains("not counted")),
        "{found:?}"
    );
}

#[test]
fn the_lines_of_inline_test_modules_are_not_production_lines() {
    let scratch = Scratch::new("count");
    // Two inline modules of 2,000 lines each: the file is 4,010 lines and holds 10 production
    // lines, and no module passes the production bar.
    let text = format!("{}{}{}", filler(10), test_module(2_000), test_module(2_000));
    scratch.write("tadoru/src/lib_like.rs", &text);
    assert_eq!(
        measure(&text),
        Measure {
            production: 10,
            modules: vec![2_000, 2_000]
        }
    );
    assert_eq!(problems_of(&scratch, &[], &[]), Vec::<String>::new());
}

#[test]
fn a_file_that_only_a_test_builds_is_left_out() {
    let scratch = Scratch::new("test_only");
    scratch.write(
        "crates/demo/src/lib.rs",
        "#[cfg(test)]\nmod tests;\n#[cfg(test)]\n#[path = \"lib/more_tests.rs\"]\nmod more;\nmod real;\n",
    );
    scratch.write("crates/demo/src/tests.rs", &filler(9_000));
    scratch.write("crates/demo/src/tests/deep.rs", &filler(9_000));
    scratch.write("crates/demo/src/lib/more_tests.rs", &filler(9_000));
    scratch.write("crates/demo/src/real.rs", &filler(3_001));
    let found = problems_of(&scratch, &[], &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("crates/demo/src/real.rs"), "{found:?}");
}

#[test]
fn a_module_declared_in_the_body_of_an_inline_test_module_is_left_out() {
    let scratch = Scratch::new("inline_body");
    scratch.write(
        "crates/inl/src/lib.rs",
        "#[cfg(test)]\nmod tests {\n    mod deep;\n    #[path = \"other/odd.rs\"]\n    mod odd;\n}\n",
    );
    scratch.write("crates/inl/src/tests/deep.rs", &filler(9_000));
    scratch.write("crates/inl/src/tests/deep/under.rs", &filler(9_000));
    scratch.write("crates/inl/src/tests/other/odd.rs", &filler(9_000));
    assert_eq!(problems_of(&scratch, &[], &[]), Vec::<String>::new());
}

#[test]
fn a_path_with_dots_and_an_all_test_cfg_are_read() {
    let scratch = Scratch::new("dots_and_all");
    scratch.write(
        "tadoru/src/cli.rs",
        "#[cfg(test)]\n#[path = \"cli/../shared/up.rs\"]\nmod up;\n\
         #[cfg(all(test, unix))]\nmod unix_only;\n\
         #[cfg(any(test, unix))]\nmod either;\n",
    );
    scratch.write("tadoru/src/shared/up.rs", &filler(9_000));
    scratch.write("tadoru/src/cli/unix_only.rs", &filler(9_000));
    scratch.write("tadoru/src/cli/either.rs", &filler(3_001));
    let found = problems_of(&scratch, &[], &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("tadoru/src/cli/either.rs"), "{found:?}");
}

#[test]
fn an_all_test_cfg_inline_module_counts_as_tests() {
    let text = format!(
        "{}#[cfg(all(test, unix))]\nmod unix {{\n    // t\n}}\n",
        filler(10)
    );
    assert_eq!(
        measure(&text),
        Measure {
            production: 10,
            modules: vec![4]
        }
    );
}

#[test]
fn a_second_module_of_a_listed_file_holds_to_the_bar() {
    let scratch = Scratch::new("second_module");
    let text = format!(
        "{}{}{}",
        filler(10),
        test_module(1_500),
        test_module(TEST_BAR + 1)
    );
    scratch.write("crates/demo/src/lib.rs", &text);
    let found = problems_of(&scratch, &[], &[("crates/demo/src/lib.rs", 1_500)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("another inline test module of 1001 lines, 1 over the bar"),
        "{found:?}"
    );

    // At the bar, the second module passes.
    let text = format!(
        "{}{}{}",
        filler(10),
        test_module(1_500),
        test_module(TEST_BAR)
    );
    scratch.write("crates/demo/src/lib.rs", &text);
    let found = problems_of(&scratch, &[], &[("crates/demo/src/lib.rs", 1_500)]);
    assert_eq!(found, Vec::<String>::new());

    // A file that is not listed holds each module to the bar.
    let found = problems_of(&scratch, &[], &[]);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn the_advice_names_the_file_that_the_module_declaration_reads() {
    assert_eq!(
        tests_file("crates/api/src/zones.rs"),
        "crates/api/src/zones/tests.rs"
    );
    assert_eq!(
        tests_file("crates/zone/src/lib.rs"),
        "crates/zone/src/tests.rs"
    );
    assert_eq!(tests_file("tadoru/src/x/mod.rs"), "tadoru/src/x/tests.rs");
    assert!(move_advice("crates/api/src/zones.rs").contains("`crates/api/src/zones/tests.rs`"));
}

#[test]
fn a_module_nested_in_the_body_of_an_inline_test_module_is_left_out() {
    let scratch = Scratch::new("inline_nested");
    scratch.write(
        "crates/nest/src/lib.rs",
        "#[cfg(test)]\nmod tests {\n    mod helpers {\n        mod x;\n    }\n}\n",
    );
    scratch.write("crates/nest/src/tests/helpers/x.rs", &filler(9_000));
    assert_eq!(problems_of(&scratch, &[], &[]), Vec::<String>::new());
}
