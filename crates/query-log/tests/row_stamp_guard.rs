//! No code of production outside the query log builds a row with `QueryRow::new`. Such a row
//! holds no proof of a flow, so the store keeps no client of it: the query path makes each row
//! with `QueryLog::row_of`, whose stamp lets the intake, the frame and a page drop the client of
//! a row that waited through an off of `store_clients`. The intake still drops the client of a
//! row with no stamp where this guard misses one.
//!
//! The guard reads the tokens of the code, so a comment or a string that names the constructor
//! passes. A test file passes by its path, or by the gate of the `mod` that declares it, with the
//! file that a `#[path]` of that `mod` names. An item under `#[cfg(test)]` passes in a file of
//! production, and so does a field or a parameter under it, up to its comma or the delimiter
//! around it. A name that a `use` or a `type` gives `QueryRow`, in any file of the workspace, is a
//! way to the constructor too.
//!
//! The limits: the guard does not follow a glob that re-exports `QueryRow`, a macro that builds
//! the path, or `<QueryRow>::new`. The intake drops the client of each such row all the same.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "support/tokens.rs"]
#[allow(dead_code)]
mod tokens;

use tokens::{At, item_end, paths, tokens, use_bindings};

/// The root of the workspace, two folders above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the root of the workspace")
        .to_path_buf()
}

/// The entries of the array `members` of the table `[workspace]` of `manifest`, read as TOML reads
/// an array of basic strings: over as many lines as it takes, with a comment to the end of its line
/// passed over, so a `]` or a `"` in a comment ends nothing.
fn member_entries(manifest: &str) -> Vec<String> {
    let table = manifest
        .find("[workspace]")
        .expect("the table of the workspace");
    let rest = &manifest[table..];
    let members = rest
        .find("\nmembers")
        .expect("the members of the workspace")
        + 1;
    let open = table + members + rest[members..].find('[').expect("the array of the members");
    let mut chars = manifest[open + 1..].chars();
    let mut found = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            ']' => return found,
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '"' => {
                let mut entry = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => entry.extend(chars.next()),
                        c => entry.push(c),
                    }
                }
                found.push(entry);
            }
            _ => {}
        }
    }
    panic!("the array of the members has no end")
}

/// The folder of each member of the workspace that the root manifest names, a glob of `*` read.
fn members() -> Vec<PathBuf> {
    let manifest = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let mut found = Vec::new();
    for member in member_entries(&manifest) {
        match member.strip_suffix("/*") {
            Some(folder) => {
                for entry in std::fs::read_dir(root().join(folder)).unwrap().flatten() {
                    if entry.path().join("Cargo.toml").is_file() {
                        found.push(entry.path());
                    }
                }
            }
            None => found.push(root().join(member)),
        }
    }
    found.sort();
    found
}

/// Whether the file at `relative`, from `src/`, is a test by its path.
fn a_test_by_path(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with("_tests.rs")
        || matches!(name, "tests.rs" | "testing.rs")
        || relative.parent().is_some_and(|parent| {
            parent.components().any(|part| {
                let part = part.as_os_str().to_str().unwrap_or("");
                part == "tests" || part == "fixtures" || part.ends_with("_tests")
            })
        })
}

/// Whether the attribute at `at` gates its item to a test build: `#[cfg(test)]` or
/// `#[cfg(all(test, ..))]`. Its length in tokens where it does.
fn test_gate(tokens: &[At], at: usize) -> Option<usize> {
    let is =
        |offset: usize, check: &dyn Fn(&At) -> bool| tokens.get(at + offset).is_some_and(check);
    let opens = is(0, &|token| token.is_mark('#'))
        && is(1, &|token| token.is_mark('['))
        && is(2, &|token| token.is("cfg"))
        && is(3, &|token| token.is_mark('('));
    if !opens {
        return None;
    }
    let plain = is(4, &|token| token.is("test")) && is(5, &|token| token.is_mark(')'));
    let all = is(4, &|token| token.is("all"))
        && is(5, &|token| token.is_mark('('))
        && is(6, &|token| token.is("test"));
    if !plain && !all {
        return None;
    }
    let mut end = at + 4;
    while end < tokens.len() && !tokens[end].is_mark(']') {
        end += 1;
    }
    Some(end + 1 - at)
}

/// A module that a test gate declares: its name, and the file that a `#[path]` of it names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gated {
    name: String,
    path: Option<String>,
}

/// The string of `path = "..."` on the line `line` of `source`, from 1.
fn path_on(source: &str, line: usize) -> Option<String> {
    let text = source.lines().nth(line.checked_sub(1)?)?;
    let after = text[text.find("path")? + 4..]
        .trim_start()
        .strip_prefix('=')?;
    let quoted = after.trim_start().strip_prefix('"')?;
    Some(quoted[..quoted.find('"')?].to_owned())
}

/// The start of the attributes right before the token at `at`: each `#[..]` that ends where the
/// next begins.
fn attributes_before(all: &[At], mut at: usize) -> usize {
    while at > 0 && all[at - 1].is_mark(']') {
        let mut depth = 0usize;
        let mut open = at - 1;
        loop {
            if all[open].is_mark(']') {
                depth += 1;
            } else if all[open].is_mark('[') {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            if open == 0 {
                return at;
            }
            open -= 1;
        }
        if open == 0 || !all[open - 1].is_mark('#') {
            return at;
        }
        at = open - 1;
    }
    at
}

/// The tokens of `source` with each item, field or parameter under a test gate left out, and the
/// modules that a test gate declares with `mod name;`.
fn production_tokens(source: &str) -> (Vec<At>, Vec<Gated>) {
    let all = tokens(source);
    let (mut kept, mut gated) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at < all.len() {
        let Some(gate) = test_gate(&all, at) else {
            kept.push(all[at].clone());
            at += 1;
            continue;
        };
        let start = at + gate;
        let end = item_end(&all, start);
        let item = &all[start..end];
        if let [.., module, name, semicolon] = item
            && module.is("mod")
            && semicolon.is_mark(';')
            && let Some(name) = name.word()
        {
            // Each attribute of the `mod`, before its gate and after it.
            let attributes = &all[attributes_before(&all, at)..end];
            let path = attributes
                .windows(2)
                .find(|pair| pair[0].is("path") && pair[1].is_mark('='))
                .and_then(|pair| path_on(source, pair[0].line));
            gated.push(Gated {
                name: name.to_owned(),
                path,
            });
        }
        at = end;
    }
    (kept, gated)
}

/// The names that `source` gives a name of `names`: each local name of a `use` of one, and each
/// `type` whose path ends in one.
fn names_of_the_row(source: &str, names: &BTreeSet<String>) -> Vec<String> {
    let (tokens, _) = production_tokens(source);
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.is("use") {
            let (bindings, _) = use_bindings(&tokens, at);
            for binding in bindings {
                if binding.path.last().is_some_and(|last| names.contains(last)) {
                    found.extend(binding.local);
                }
            }
        }
        if token.is("type")
            && let (Some(name), Some(equals)) = (tokens.get(at + 1), tokens.get(at + 2))
            && equals.is_mark('=')
            && let Some(name) = name.word()
        {
            let end = (at + 3..tokens.len())
                .find(|end| tokens[*end].is_mark(';'))
                .unwrap_or(tokens.len());
            let aliased = paths(&tokens[at + 3..end]);
            if aliased
                .first()
                .is_some_and(|(_, path)| path.last().is_some_and(|last| names.contains(last)))
            {
                found.push(name.to_owned());
            }
        }
    }
    found
}

/// The lines of `source` that reach `QueryRow::new`: a path that ends in `new` after a name of
/// `names`, and a `use` of the constructor itself.
fn refusals(source: &str, names: &BTreeSet<String>) -> Vec<usize> {
    let (tokens, _) = production_tokens(source);
    let mut found = Vec::new();
    for (at, path) in paths(&tokens) {
        if let [.., row, new] = path.as_slice()
            && names.contains(row)
            && new == "new"
        {
            found.push(tokens[at].line);
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// The path of the module of the file `relative`, from `src/`: its path with no extension, and
/// the folder of a `mod.rs`.
fn module_of(relative: &Path) -> PathBuf {
    let module = relative.with_extension("");
    match module.file_name().and_then(|name| name.to_str()) {
        Some("mod") => module.parent().unwrap().to_path_buf(),
        _ => module,
    }
}

/// Each file of production under `src`, by its path from `src`: each `.rs` file that is no test
/// by its path, and that no test gate of its parent declares, by its name or by its `#[path]`.
fn production_files(src: &Path) -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    let mut walk = vec![src.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path.strip_prefix(src).unwrap().to_path_buf();
                files.push((relative, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    // A module that a test gate declares, and each module below it, is a test.
    let mut gated: BTreeSet<PathBuf> = BTreeSet::new();
    for (relative, source) in &files {
        let (_, modules) = production_tokens(source);
        let name = relative
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("");
        let here = relative.parent().unwrap().to_path_buf();
        let folder = match name {
            "lib" | "main" | "mod" => here.clone(),
            _ => relative.with_extension(""),
        };
        for module in modules {
            gated.insert(match module.path {
                Some(path) => module_of(&here.join(path)),
                None => folder.join(module.name),
            });
        }
    }
    files.retain(|(relative, _)| {
        let module = module_of(relative);
        !a_test_by_path(relative) && !gated.iter().any(|gate| module.starts_with(gate))
    });
    files.sort();
    files
}

/// The refusals of `files`, each file with the lines of its refusals: the names of the row are
/// those of every file of `named` and `QueryRow`.
fn refusals_of(
    files: &[(String, String)],
    named: &[(String, String)],
) -> Vec<(String, Vec<usize>)> {
    // A name of a name is a name too: the names grow until no file gives a new one.
    let mut names: BTreeSet<String> = BTreeSet::from([String::from("QueryRow")]);
    loop {
        let before = names.len();
        for (_, source) in named {
            let found = names_of_the_row(source, &names);
            names.extend(found);
        }
        if names.len() == before {
            break;
        }
    }
    files
        .iter()
        .map(|(file, source)| (file.clone(), refusals(source, &names)))
        .filter(|(_, lines)| !lines.is_empty())
        .collect()
}

/// Files, each by its path with its text.
type Files = Vec<(String, String)>;

/// The files of production of the workspace, by their path from the root: those of the query log
/// apart, for the names of the row that it gives.
fn workspace_files() -> (Files, Files) {
    let (mut outside, mut log) = (Vec::new(), Vec::new());
    for member in members() {
        let into = match member.ends_with("crates/query-log") {
            true => &mut log,
            false => &mut outside,
        };
        let shown = member.strip_prefix(root()).unwrap().display().to_string();
        for (relative, source) in production_files(&member.join("src")) {
            into.push((format!("{shown}/src/{}", relative.display()), source));
        }
    }
    (outside, log)
}

/// No file of production outside the query log reaches `QueryRow::new`. Break: `row_for` of the
/// pipeline builds its row with `QueryRow::new` again.
#[test]
fn no_code_of_production_outside_the_log_builds_a_row_with_no_stamp() {
    let (outside, log) = workspace_files();
    let named: Vec<_> = outside.iter().chain(&log).cloned().collect();
    let found = refusals_of(&outside, &named);
    assert!(
        found.is_empty(),
        "a row of `QueryRow::new` holds no stamp, and the store keeps no client of it. Make the \
         row with `QueryLog::row_of`: {found:?}"
    );
}

/// The members of the workspace come from the whole array, over its lines, past a comment that
/// holds a `]` before the last member, and hold the pipeline and the binary. Breaks: the guard
/// reads the line of `members` alone; the guard ends the array at the first `]`.
#[test]
fn the_members_hold_the_pipeline_and_the_binary() {
    let manifest = "[package]\nname = \"x\"\n\n[workspace]\nmembers = [\n  \"crates/*\", # the crates\n  \
                    \"tadoru\", # a ] and a \" in a comment\n  \"xtask\",\n]\n";
    assert_eq!(member_entries(manifest), ["crates/*", "tadoru", "xtask"]);
    let found = members();
    for member in ["crates/pipeline", "tadoru"] {
        assert!(found.contains(&root().join(member)), "{member}: {found:?}");
    }
}

/// The reader refuses a call of the constructor, a call through a name that a `use` gives the
/// type, and a `use` of the constructor, also in the body of a function with a parameter under
/// `#[cfg(test)]`. It passes a comment, a string, an item under a test gate and `row_of`. Break:
/// a `use` that gives the type another name is not followed.
#[test]
fn the_reader_refuses_the_constructor_and_passes_the_rest() {
    let passing = "\
// QueryRow::new(facts, privacy) in a comment
fn made(log: &QueryLog) -> QueryRow {
    let _ = \"QueryRow::new\";
    log.row_of(facts, privacy)
}
#[cfg(test)]
mod tests {
    fn row() -> QueryRow { query_log::QueryRow::new(facts, privacy) }
}
#[cfg(all(test, target_os = \"linux\"))]
fn other() { QueryRow::new(facts, privacy); }
";
    let names = |source: &str| {
        let mut names = BTreeSet::from([String::from("QueryRow")]);
        let found = names_of_the_row(source, &names);
        names.extend(found);
        names
    };
    assert_eq!(refusals(passing, &names(passing)), Vec::<usize>::new());
    let refused = "\
use query_log::QueryRow as Row;
use query_log::QueryRow::new as made;
fn one() { query_log::QueryRow::new(facts, privacy); }
fn two() { Row::new(facts, privacy); }
fn three(#[cfg(test)] probe: u8, log: &QueryLog) -> QueryRow {
    QueryRow::new(facts, privacy)
}
";
    assert_eq!(refusals(refused, &names(refused)), [2, 3, 4, 6]);
}

/// A name that a `pub use` of one file, or a `type` of another, gives `QueryRow` is followed in
/// every file, and so is a name of that name: a re-export as `LogRow`, and then an import of
/// `LogRow` as `Row`. Breaks: the names of the row come from the file that calls the constructor
/// alone; the names follow `QueryRow` alone, and no name of a name.
#[test]
fn a_name_of_the_row_from_another_file_is_followed() {
    // The file that calls comes first, and each name before the name it names, so the names
    // take three rounds of the files.
    let files = [
        (
            String::from("other.rs"),
            String::from(
                "use crate::chain::LogRow as Row;\nfn f() { Made::new(a, b); }\n\
                 fn g() { Built::new(a, b); }\nfn h() { Row::new(a, b); }\n",
            ),
        ),
        (
            String::from("chain.rs"),
            String::from("pub use crate::Made as LogRow;\n"),
        ),
        (
            String::from("lib.rs"),
            String::from("pub use query_log::QueryRow as Made;\n"),
        ),
        (
            String::from("kind.rs"),
            String::from("pub type Built = query_log::QueryRow;\n"),
        ),
    ];
    let found = refusals_of(&files[..1], &files);
    assert_eq!(found, [(String::from("other.rs"), vec![2, 3, 4])]);
}

/// A file that a test gate declares is a test, with each file below it, and so is the file that
/// a `#[path]` of a gated `mod` names, with the `#[path]` after the gate or before it. A file of
/// production beside them is read, also where a module of the same name has a gate and a
/// `#[path]`. Breaks: the walk reads the gated module as production; the guard reads the
/// attributes after the gate alone.
#[test]
fn a_module_behind_a_test_gate_is_a_test() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path();
    std::fs::create_dir_all(src.join("seen/deep")).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "mod made;\n#[cfg(test)]\nmod seen;\n#[cfg(test)]\n#[path = \"twin_fixture.rs\"]\nmod twin;\n\
         #[cfg(not(test))]\nmod twin;\n#[path = \"pair_fixture.rs\"]\n#[cfg(test)]\nmod pair;\n\
         #[cfg(not(test))]\nmod pair;\n",
    )
    .unwrap();
    for file in [
        "made.rs",
        "seen.rs",
        "seen/deep.rs",
        "twin.rs",
        "twin_fixture.rs",
        "pair.rs",
        "pair_fixture.rs",
    ] {
        std::fs::write(src.join(file), "fn f() { QueryRow::new(a, b); }\n").unwrap();
    }
    let files: Vec<PathBuf> = production_files(src)
        .into_iter()
        .map(|(relative, _)| relative)
        .collect();
    assert_eq!(
        files,
        ["lib.rs", "made.rs", "pair.rs", "twin.rs"].map(PathBuf::from)
    );
}
