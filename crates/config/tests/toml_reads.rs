//! Every `toml_edit` document of the write path is read through `settings::toml_text`.
//!
//! `toml_edit` 0.23.10 panics on some text that does not read, and `toml_text` reads it with the
//! `toml` crate first. Clippy refuses `Document::parse` (see `clippy.toml`), but it cannot name
//! `FromStr for DocumentMut`, so this test scans the sources for a parse that skips the helper.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Whether the attribute `line` gates its item to test builds: `#[cfg(test)]` or
/// `#[cfg(all(test, ..))]`. A `cfg(any(test, ..))` item is production code.
fn is_test_cfg(line: &str) -> bool {
    // Cut after `#[cfg`, so that the guard of the hook gates, which reads each predicate of this
    // file, meets no open parenthesis in a string that does not close.
    line.strip_prefix("#[cfg")
        .is_some_and(|rest| rest == "(test)]" || rest.starts_with("(all(test,"))
}

/// `path` with `.` and `..` resolved, as a key with `/`.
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

/// `line` without a leading `pub` or `pub(..)`.
fn strip_visibility(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("pub") else {
        return line;
    };
    if let Some(inner) = rest.strip_prefix('(') {
        return inner.split_once(") ").map_or(line, |(_, after)| after);
    }
    rest.strip_prefix(' ').unwrap_or(line)
}

/// The module that `line` declares, as its name and whether it opens a body (`mod name {`) rather
/// than naming a file of its own (`mod name;`).
fn declared(line: &str) -> Option<(&str, bool)> {
    let rest = strip_visibility(line.trim_start()).strip_prefix("mod ")?;
    let (name, inline) = match rest.strip_suffix(';') {
        Some(name) => (name, false),
        None => (rest.strip_suffix(" {")?, true),
    };
    let plain = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then_some((name, inline))
}

/// The attribute lines right above line `at`.
fn attributes_above<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    lines[..at]
        .iter()
        .rev()
        .take_while(|line| line.trim_start().starts_with("#["))
        .map(|line| line.trim_start())
        .collect()
}

/// The value of a `#[path = ".."]` among `attributes`.
fn path_of<'a>(attributes: &[&'a str]) -> Option<&'a str> {
    attributes
        .iter()
        .find_map(|attribute| attribute.strip_prefix("#[path = \"")?.strip_suffix("\"]"))
}

/// What a scan of `files` leaves out, from the declarations of the modules alone, as
/// [`test_only`] gives it: the files, and the test-named files that no declaration gates.
struct TestOnly {
    /// The files that only a test builds, as keys of [`normalize`].
    files: BTreeSet<String>,
    /// The files named as tests are named (a `tests.rs`, a `..._tests.rs`, a file under a folder
    /// `tests` below `src`) that no declaration behind a test attribute reaches, so the scan reads
    /// them. Each is an error: gate its module, or rename it.
    unreached: Vec<String>,
}

/// One declaration of a module in a file.
struct Declaration {
    /// The files that it can name: one for a `#[path]`, `name.rs` and `name/mod.rs` else.
    targets: Vec<String>,
    /// Whether a test attribute gates it, on it or on an inline module around it.
    gated: bool,
    /// Whether it names its file by a `#[path]`.
    by_path: bool,
}

/// The declarations of modules in the file `key` with `text`, and the folders of the inline modules
/// behind a test attribute in it. `loaded` holds the files that a `#[path]` loads, whose children
/// are beside them, as for a `mod.rs`. Inline modules are followed by their indent: a declaration
/// in one resolves in its folder, a `#[path]` in one is read from that folder, and a test attribute
/// on one gates all that it holds.
fn declarations(
    key: &str,
    text: &str,
    loaded: &BTreeSet<String>,
) -> (Vec<Declaration>, Vec<String>) {
    let (folder, file) = key.rsplit_once('/').unwrap_or(("", key));
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    let dir = match matches!(file, "lib.rs" | "main.rs" | "mod.rs") || loaded.contains(key) {
        true => folder.to_string(),
        false => format!("{folder}/{stem}"),
    };
    let lines: Vec<&str> = text.lines().collect();
    // The inline modules that the scan is inside: indent, folder, gated.
    let mut stack: Vec<(usize, String, bool)> = Vec::new();
    let mut found = Vec::new();
    let mut gated_folders = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let indent = line.len() - line.trim_start().len();
        if line.trim_start() == "}" && stack.last().is_some_and(|(open, _, _)| *open == indent) {
            stack.pop();
            continue;
        }
        let Some((name, inline)) = declared(line) else {
            continue;
        };
        let attributes = attributes_above(&lines, at);
        let (here, around) = stack
            .last()
            .map_or((dir.clone(), false), |(_, folder, gated)| {
                (folder.clone(), *gated)
            });
        let gated = around || attributes.iter().any(|a| is_test_cfg(a));
        if inline {
            let body = format!("{here}/{name}");
            if gated {
                gated_folders.push(body.clone());
            }
            stack.push((indent, body, gated));
            continue;
        }
        let path_folder = match stack.is_empty() {
            true => folder.to_string(),
            false => here.clone(),
        };
        let (targets, by_path) = match path_of(&attributes) {
            Some(path) => (vec![normalize(&format!("{path_folder}/{path}"))], true),
            None => (
                vec![format!("{here}/{name}.rs"), format!("{here}/{name}/mod.rs")],
                false,
            ),
        };
        found.push(Declaration {
            targets,
            gated,
            by_path,
        });
    }
    (found, gated_folders)
}

/// The files under `prefix`, a folder with its `/`.
fn under<'a>(known: &'a BTreeSet<&'a str>, prefix: &'a str) -> impl Iterator<Item = String> + 'a {
    known
        .iter()
        .filter(move |key| key.starts_with(prefix))
        .map(|key| (*key).to_string())
}

/// The files of `files` that only a test builds, from the declarations of their modules, as the
/// size guard of the binary reads them. A module that a file declares behind `#[cfg(test)]` or
/// `#[cfg(all(test, ..))]`, as `mod name;` or with a `#[path]`, or inside an inline module behind
/// such an attribute, is test-only, and so is every module that a test-only file declares, and
/// every file under the folder of a test-only module, unless production code builds it too: a
/// file that the crate roots reach through declarations with no test attribute, from files that
/// are not test-only. The roots are the files that no file declares. A `#[path]` is read from the
/// folder of the file, or of its inline module, with `.` and `..` resolved, and the children of a
/// file that a `#[path]` loads are beside it, as for a `mod.rs`. A module behind
/// `cfg(any(test, ..))` is production code. The names of the files decide nothing, and only feed
/// the cross-check of [`TestOnly::unreached`].
fn test_only(files: &[(PathBuf, String)]) -> TestOnly {
    let keyed: Vec<(String, &str)> = files
        .iter()
        .map(|(path, text)| (normalize(&path.to_string_lossy()), text.as_str()))
        .collect();
    let known: BTreeSet<&str> = keyed.iter().map(|(key, _)| key.as_str()).collect();
    // The files that a `#[path]` loads, read until they stop changing, since an inline module of
    // a loaded file reads its `#[path]` from the folder of that module. Each round can only follow
    // one more file, so as many rounds as files are enough, and a set that still changes after them
    // fails the scan rather than reading a file it cannot place.
    let mut loaded: BTreeSet<String> = BTreeSet::new();
    let mut settled = false;
    for _ in 0..=keyed.len() {
        let mut next = BTreeSet::new();
        for (key, text) in &keyed {
            for declaration in declarations(key, text, &loaded).0 {
                if declaration.by_path {
                    next.extend(declaration.targets);
                }
            }
        }
        if next == loaded {
            settled = true;
            break;
        }
        loaded = next;
    }
    assert!(
        settled,
        "the files that a #[path] loads did not settle in {} rounds",
        keyed.len() + 1
    );
    // Each declaration that names a known file: (parent, child, gated).
    let mut edges: Vec<(String, String, bool)> = Vec::new();
    let mut found: BTreeSet<String> = BTreeSet::new();
    for (key, text) in &keyed {
        let (declared, gated_folders) = declarations(key, text, &loaded);
        for folder in gated_folders {
            found.extend(under(&known, &format!("{folder}/")));
        }
        for declaration in declared {
            for target in declaration.targets {
                if known.contains(target.as_str()) {
                    edges.push((key.clone(), target, declaration.gated));
                }
            }
        }
    }
    // The candidates: the gated modules, then the modules of test-only files and the files under
    // the folders of those, until nothing changes.
    found.extend(
        edges
            .iter()
            .filter(|(_, _, gated)| *gated)
            .map(|(_, child, _)| child.clone()),
    );
    loop {
        let before = found.len();
        for (parent, child, _) in &edges {
            if found.contains(parent) {
                found.insert(child.clone());
            }
        }
        let folders: Vec<String> = found
            .iter()
            .filter(|key| !loaded.contains(*key))
            .map(|key| match key.strip_suffix("/mod.rs") {
                Some(folder) => format!("{folder}/"),
                None => format!("{}/", key.strip_suffix(".rs").unwrap_or(key)),
            })
            .collect();
        for prefix in folders {
            found.extend(under(&known, &prefix));
        }
        if found.len() == before {
            break;
        }
    }
    // Production: the roots, then each file that a production file declares with no test
    // attribute, until nothing changes. A candidate that production reaches is built by it too.
    let declared: BTreeSet<&str> = edges.iter().map(|(_, child, _)| child.as_str()).collect();
    let mut production: BTreeSet<String> = known
        .iter()
        .filter(|key| !declared.contains(*key) && !found.contains(**key))
        .map(|key| (*key).to_string())
        .collect();
    loop {
        let before = production.len();
        for (parent, child, gated) in &edges {
            if !*gated && production.contains(parent) {
                production.insert(child.clone());
            }
        }
        if production.len() == before {
            break;
        }
    }
    let found: BTreeSet<String> = found.difference(&production).cloned().collect();
    let unreached = keyed
        .iter()
        .map(|(key, _)| key)
        .filter(|key| !found.contains(*key))
        .filter(|key| {
            let parts: Vec<&str> = key.split('/').collect();
            let below_src = parts
                .iter()
                .rposition(|part| *part == "src")
                .map_or(&parts[..], |at| &parts[at + 1..]);
            let name = parts.last().copied().unwrap_or("");
            name == "tests.rs"
                || name.ends_with("_tests.rs")
                || below_src[..below_src.len().saturating_sub(1)].contains(&"tests")
        })
        .cloned()
        .collect();
    TestOnly {
        files: found,
        unreached,
    }
}

/// The text up to the first `#[cfg(test)]` that opens an inline module, `mod name {`, after any
/// attributes. A `#[cfg(test)]` on an item, such as a function or an alias, does not end the code,
/// and neither does one on a module of its own file, `mod name;`, which production code follows.
fn code_of(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let end = (0..lines.len())
        .find(|&at| {
            lines[at] == "#[cfg(test)]"
                && lines[at + 1..]
                    .iter()
                    .find(|line| !line.starts_with("#["))
                    .is_some_and(|line| {
                        (line.starts_with("mod ") || line.starts_with("pub mod "))
                            && line.trim_end().ends_with('{')
                    })
        })
        .unwrap_or(lines.len());
    lines[..end].join("\n")
}

/// The reasons why `code` parses a `toml_edit` document by itself: a named parse, or a `.parse(`
/// within two lines of a mention of `DocumentMut`.
fn raw_parses(code: &str) -> Vec<String> {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.starts_with("//") {
            continue;
        }
        let named = line.contains("parse::<toml_edit::DocumentMut>")
            || line.contains("toml_edit::Document::")
            || line.contains("toml_edit::ImDocument")
            || line.contains("Document::parse");
        let built = line.contains("DocumentMut")
            && lines[at..lines.len().min(at + 3)]
                .iter()
                .any(|near| near.contains(".parse("));
        if named || built {
            found.push(format!("line {}: {line}", at + 1));
        }
    }
    found
}

#[test]
fn no_toml_edit_document_is_parsed_outside_toml_text() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    // The rules of the files, which hold the strict read of `toml_text`.
    rust_files(&root.join("../settings/src"), &mut files);
    // The command line of the binary, whose commands each have a file of their own below `cli/`.
    files.push(root.join("../../tadoru/src/cli.rs"));
    rust_files(&root.join("../../tadoru/src/cli"), &mut files);
    let sources: Vec<(PathBuf, String)> = files
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(&file).expect("source file");
            (file, text)
        })
        .collect();
    let skipped = test_only(&sources);
    assert!(
        skipped.unreached.is_empty(),
        "a file named as a test that no module behind a test attribute declares, so this scan \
         reads it: gate its module, or rename it:\n{}",
        skipped.unreached.join("\n")
    );
    let mut bad = Vec::new();
    for (file, text) in &sources {
        if skipped.files.contains(&normalize(&file.to_string_lossy()))
            || file.file_name().is_some_and(|name| name == "toml_text.rs")
            || file
                .components()
                .any(|part| part.as_os_str() == "toml_text")
        {
            continue;
        }
        for reason in raw_parses(&code_of(text)) {
            bad.push(format!("{}: {reason}", file.display()));
        }
    }
    assert!(
        bad.is_empty(),
        "read a toml_edit document through settings::toml_text:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_scan_sees_a_direct_parse() {
    assert!(!raw_parses("let d: toml_edit::DocumentMut = text.parse()?;").is_empty());
    assert!(!raw_parses("text.parse::<toml_edit::DocumentMut>()").is_empty());
    assert!(!raw_parses("toml_edit::Document::parse(text)").is_empty());
    assert!(raw_parses("settings::toml_text::editable(text)").is_empty());
}

#[test]
fn the_code_ends_at_the_test_module_and_not_at_a_test_item() {
    let text = "#[cfg(test)]\ntype A = u8;\nfn f() {}\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n    \
                fn g() {}\n}\n";
    assert_eq!(code_of(text), "#[cfg(test)]\ntype A = u8;\nfn f() {}");
}

/// A module of its own file behind `#[cfg(test)]` ends no code: the production code after it is
/// read. Break: end the code at `mod name;`, and the parse after it is not found.
#[test]
fn the_code_goes_on_past_a_test_module_of_its_own_file() {
    let text = "#[cfg(test)]\nmod t;\nfn f() { x.parse::<toml_edit::DocumentMut>() }";
    assert_eq!(code_of(text), text);
    assert!(!raw_parses(&code_of(text)).is_empty());
}

/// The scan of `src/edit.rs` reaches its writes of `toml_edit` documents, past the modules of
/// tests of their own files that come first in it, the scan of `tadoru/src/cli.rs` reaches its
/// last production item, and the scan reads `tadoru/src/cli/config.rs` as production code.
/// Break: end the code at the first `mod name;` behind `#[cfg(test)]`, and the code of
/// `edit.rs` ends at its first lines.
#[test]
fn the_scan_reaches_the_code_after_the_test_modules_of_their_own_files() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let edit = fs::read_to_string(root.join("../settings/src/edit.rs")).expect("edit.rs");
    assert!(
        code_of(&edit).contains("fn check_known("),
        "the scan ends before the toml_edit code of edit.rs"
    );
    let cli = fs::read_to_string(root.join("../../tadoru/src/cli.rs")).expect("cli.rs");
    assert!(
        code_of(&cli).contains("impl config::command::Preflight for StoppedChecks"),
        "the scan ends before the last item of cli.rs"
    );
    // The command `tadoru config` writes toml text, and its file is read too, as production code.
    let mut files = Vec::new();
    rust_files(&root.join("../../tadoru/src/cli"), &mut files);
    let sources: Vec<(PathBuf, String)> = files
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(&file).expect("source file");
            (file, text)
        })
        .collect();
    let config = normalize(
        &root
            .join("../../tadoru/src/cli/config.rs")
            .to_string_lossy(),
    );
    assert!(
        sources
            .iter()
            .any(|(file, _)| normalize(&file.to_string_lossy()) == config)
            && !test_only(&sources).files.contains(&config),
        "the scan does not read tadoru/src/cli/config.rs"
    );
}

/// The scan leaves out each file that only a test builds, from the declarations alone: a gated
/// `mod name;`, a gated `#[path]` with `..` in it, the files under the folder of a gated module and
/// of an inline test module, the modules that a test-only file declares, and those that a file
/// loaded by `#[path]` declares beside it. It reads every other file, whatever its name: a module
/// behind `cfg(any(test, ..))` named `shared_tests.rs`, and a production `#[path]` into a folder
/// `tests`. Those two are the test-named files that no gated declaration reaches. Breaks run: drop
/// the gated declarations, and `hooks.rs` is read; decide by name, and `shared_tests.rs` is left
/// out; resolve a child of a loaded file in its own folder, and `beside.rs` is read. A file that
/// a gated module would take in, `tests/parse_fixture.rs` under the folder of `tests.rs`, is read
/// where an ungated `#[path]` builds it too, and a declaration inside an inline module resolves in
/// its folder, a `#[path]` there too. Breaks run: leave production out, and `parse_fixture.rs` is
/// left out; resolve inside an inline module from the folder of the file, and `gated_child.rs` and
/// `other.rs` are read.
#[test]
fn the_scan_leaves_out_the_files_that_only_a_test_builds() {
    let lib = "#[cfg(test)]\nmod tests;\n#[cfg(all(test, debug_assertions))]\n#[allow(x)]\nmod hooks;\n\
               mod real;\n#[cfg(test)]\n#[path = \"real/../real/check.rs\"]\nmod check;\n\
               #[cfg(any(test, debug_assertions))]\nmod shared_tests;\n\
               #[path = \"cli/tests/support.rs\"]\nmod support;\n#[path = \"loaded/file.rs\"]\n\
               mod loaded;\n#[cfg(test)]\nmod inline {\n    mod child;\n    #[path = \"other.rs\"]\n    mod other;\n\
               }\nmod outer {\n    #[cfg(test)]\n    mod gated_child;\n    mod plain;\n}\n\
               #[path = \"tests/parse_fixture.rs\"]\nmod parse_fixture;\n";
    let files: Vec<(PathBuf, String)> = [
        ("c/src/lib.rs", lib),
        ("c/src/tests.rs", "mod helper;\n"),
        ("c/src/tests/helper.rs", ""),
        ("c/src/hooks.rs", ""),
        ("c/src/hooks/deep.rs", ""),
        ("c/src/real.rs", "mod inner;\n"),
        ("c/src/real/inner.rs", ""),
        ("c/src/real/check.rs", ""),
        ("c/src/shared_tests.rs", ""),
        ("c/src/cli/tests/support.rs", ""),
        ("c/src/loaded/file.rs", "#[cfg(test)]\nmod beside;\n"),
        ("c/src/loaded/beside.rs", ""),
        ("c/src/inline/child.rs", ""),
        ("c/src/inline/other.rs", ""),
        ("c/src/outer/gated_child.rs", ""),
        ("c/src/outer/plain.rs", ""),
        ("c/src/tests/parse_fixture.rs", ""),
    ]
    .iter()
    .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
    .collect();
    let skipped = test_only(&files);
    assert_eq!(
        skipped.files.iter().collect::<Vec<_>>(),
        [
            "c/src/hooks.rs",
            "c/src/hooks/deep.rs",
            "c/src/inline/child.rs",
            "c/src/inline/other.rs",
            "c/src/loaded/beside.rs",
            "c/src/outer/gated_child.rs",
            "c/src/real/check.rs",
            "c/src/tests.rs",
            "c/src/tests/helper.rs",
        ]
    );
    assert_eq!(
        skipped.unreached,
        [
            "c/src/shared_tests.rs",
            "c/src/cli/tests/support.rs",
            "c/src/tests/parse_fixture.rs",
        ]
    );
}

/// A chain of three `#[path]` modules, each inside an inline module of the file before it, ends
/// in a test module behind `#[cfg(test)]`: each `#[path]` is read from the folder of its inline
/// module, beside the file that loaded it, which the scan knows only once it followed the file
/// before. So the set of the loaded files settles after four rounds, and the test module at the
/// end of the chain is test-only. Break: stop after two rounds, and it is read.
#[test]
fn the_scan_follows_a_chain_of_paths_inside_inline_modules() {
    let files: Vec<(PathBuf, String)> = [
        ("c/src/lib.rs", "#[path = \"a/x.rs\"]\nmod x;\n"),
        (
            "c/src/a/x.rs",
            "mod m {\n    #[path = \"y.rs\"]\n    mod y;\n}\n",
        ),
        (
            "c/src/a/m/y.rs",
            "mod n {\n    #[path = \"w.rs\"]\n    mod w;\n}\n",
        ),
        (
            "c/src/a/m/n/w.rs",
            "mod k {\n    #[cfg(test)]\n    #[path = \"tests.rs\"]\n    mod t;\n}\n",
        ),
        ("c/src/a/m/n/k/tests.rs", ""),
    ]
    .iter()
    .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
    .collect();
    let skipped = test_only(&files);
    assert_eq!(
        skipped.files.iter().collect::<Vec<_>>(),
        ["c/src/a/m/n/k/tests.rs"]
    );
    assert!(skipped.unreached.is_empty(), "{:?}", skipped.unreached);
}
