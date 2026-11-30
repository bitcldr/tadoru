//! No code of `config` or `zone-store` opens a journal file by its path, but the held open of
//! `zone_store::journal::held`: a named pipe, a socket or a link at `zones/<id>/updates.jnl`, at
//! `updates.jnl.new` or at the copy of a prune, `updates.jnl.prune`, would make such an open wait
//! for ever, or read a file that is not the journal of this node.
//!
//! The test reads every Rust file of `crates/config/src` and `crates/zone-store/src` but
//! `held.rs`, with its comments blanked, and leaves out the code that only a test builds: a file
//! of a module that a test attribute declares, a file under a folder `tests` or named `tests.rs`,
//! and each item or statement behind `#[cfg(test)]` or `#[cfg(all(test, ...))]`. A code of
//! `cfg(any(test, ...))` builds outside a test too, so it is read. A function fails where its body
//! both names a journal path and opens a file:
//!
//! - it names a journal path where it names `journal::FILE`, the word `FILE` in a file whose `FILE`
//!   is that of the journal (a module of `zone_store::journal`, or a file that imports it), the
//!   word `PRUNED`, `self.old`, a string that starts with `updates.jnl`, or `journal_path(`;
//! - it opens a file where it calls `File::open`, `File::create`, `File::options`, `OpenOptions`,
//!   `fs::read`, `fs::read_to_string`, `fs::write`, `fs::copy`, `fs::open`, `openat`, `.open(` or
//!   `open_file(`, or names a function of its own file that takes a path and calls one of them.
//!
//! `ALLOWED` names each function that does both and opens no journal by its path, with the opens
//! it holds, each with its count, and the reason. A function that holds another open, or another
//! count of one, fails, so an allowed function cannot gain a read of a journal unseen. Each entry
//! must still match a function, so the list does not outlive the code. The scan reads names, not
//! the flow of values: a function that opens a path that its caller made, or a path in a field
//! other than `self.old`, names no journal, and this test does not see it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The source trees that the scan reads, below the root of the repository.
const TREES: [&str; 2] = ["crates/config/src", "crates/zone-store/src"];

/// The one file that may open a journal: the held open.
const HELD: &str = "crates/zone-store/src/journal/held.rs";

/// The functions that name a journal path and open a file, and open no journal by its path: the
/// file, the name of the function, each open that it holds with its count, and why.
type Allowed = (
    &'static str,
    &'static str,
    &'static [(&'static str, usize)],
    &'static str,
);

const ALLOWED: &[Allowed] = &[
    (
        "crates/config/src/command/stub_restore.rs",
        "unjudged",
        &[("zones_in", 1)],
        "zones_in lists the zones of a revision through held directories of the walk; the place of \
         each journal is looked at with there_below, which opens no file",
    ),
    (
        "crates/config/src/command/journal/updates/aside.rs",
        "move_aside",
        &[("OpenOptions", 1), (".open(", 1)],
        "the file moved aside is synced through the held reader; the name aside is reserved with \
         create_new, which opens nothing that stands there",
    ),
    (
        "crates/zone-store/src/journal.rs",
        "create",
        &[("create_named", 1)],
        "a test hook that makes a new journal through create_named",
    ),
    (
        "crates/zone-store/src/journal.rs",
        "write_new",
        &[("create_named", 1)],
        "makes updates.jnl.new through create_named",
    ),
    (
        "crates/zone-store/src/journal.rs",
        "create_named",
        &[("OpenOptions", 2), (".open(", 1)],
        "makes a new journal with create_new, which opens nothing that stands at the name and \
         follows no link; the second OpenOptions is OpenOptionsExt, for its mode",
    ),
    (
        "crates/zone-store/src/journal/rewrite.rs",
        "make",
        &[("OpenOptions", 2), (".open(", 1)],
        "the journal opens held (reader_held); the copy of a prune, updates.jnl.prune, is made \
         with create_new; the second OpenOptions is OpenOptionsExt, for its mode",
    ),
];

/// The calls that open a file.
const OPENS: [&str; 12] = [
    "File::open(",
    "File::create(",
    "File::options(",
    "OpenOptions",
    "fs::read(",
    "fs::read_to_string(",
    "fs::write(",
    "fs::copy(",
    "fs::open(",
    "openat(",
    ".open(",
    "open_file(",
];

/// `text` with every comment blanked, and with the text of every string and char literal blanked
/// too where `strings` says so. A blank is a space, and a line end stays, so an offset names the
/// same place in both.
fn blanked(text: &str, strings: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = chars.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for c in out.iter_mut().take(to).skip(from) {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            let end = (i..chars.len())
                .find(|&j| chars[j] == '\n')
                .unwrap_or(chars.len());
            blank(&mut out, i, end);
            i = end;
        } else if c == '/' && next == Some('*') {
            let (mut depth, mut j) = (1, i + 2);
            while j < chars.len() && depth > 0 {
                if chars[j] == '/' && chars.get(j + 1) == Some(&'*') {
                    depth += 1;
                    j += 2;
                } else if chars[j] == '*' && chars.get(j + 1) == Some(&'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if c == 'r'
            && (next == Some('"') || next == Some('#'))
            && !i
                .checked_sub(1)
                .is_some_and(|b| chars[b].is_alphanumeric() || chars[b] == '_')
        {
            let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
            if chars.get(i + 1 + hashes) != Some(&'"') {
                i += 1;
                continue;
            }
            let start = i + 2 + hashes;
            let mut j = start;
            while j < chars.len() {
                if chars[j] == '"' && chars[j + 1..].iter().take(hashes).all(|&h| h == '#') {
                    break;
                }
                j += 1;
            }
            if strings {
                blank(&mut out, start, j);
            }
            i = j + 1 + hashes;
        } else if c == '"' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '"' {
                j += if chars[j] == '\\' { 2 } else { 1 };
            }
            if strings {
                blank(&mut out, i + 1, j);
            }
            i = j + 1;
        } else if c == '\'' {
            // A char literal, or a lifetime, which has no closing quote.
            let end = match next {
                Some('\\') => (i + 2..chars.len()).find(|&j| chars[j] == '\''),
                Some(_) if chars.get(i + 2) == Some(&'\'') => Some(i + 2),
                _ => None,
            };
            match end {
                Some(end) => {
                    if strings {
                        blank(&mut out, i + 1, end);
                    }
                    i = end + 1;
                }
                None => i += 1,
            }
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// Whether `text` holds `word` with no letter, digit or `_` on either side.
fn has_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let inside = |at: usize| {
        bytes
            .get(at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    };
    text.match_indices(word)
        .any(|(at, _)| !at.checked_sub(1).is_some_and(inside) && !inside(at + word.len()))
}

/// The end of the item or statement that starts at `from` in the code `code`: past its first `;`
/// at depth 0, or past the block that its first `{` at depth 0 opens.
fn item_end(code: &[char], from: usize) -> usize {
    let mut depth = 0usize;
    let mut i = from;
    while i < code.len() {
        match code[i] {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            ';' if depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    code.len()
}

/// The end of the attribute that starts at `from` with `#[`: past its closing `]`.
fn attribute_end(code: &[char], from: usize) -> usize {
    let mut depth = 0usize;
    for (i, c) in code.iter().enumerate().skip(from + 1) {
        match c {
            '[' | '(' => depth += 1,
            ']' | ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// Whether the attribute `attribute`, with its strings blanked, builds its item for a test only:
/// `#[cfg(test)]` or `#[cfg(all(test, ...))]`.
fn for_tests(attribute: &str) -> bool {
    let inner: String = attribute.chars().filter(|c| !c.is_whitespace()).collect();
    inner == "#[cfg(test)]" || inner.starts_with("#[cfg(all(test,")
}

/// A function of a source file, as the scan reads it.
struct Function {
    name: String,
    line: usize,
    /// From `fn` to the brace that opens the body, with strings blanked.
    signature: String,
    /// The body with strings blanked, for the opens.
    code: String,
    /// The body with its strings, for the names of a journal.
    coded: String,
}

/// A source file, read for the scan: `code` with comments and strings blanked, `coded` with
/// comments alone blanked, and each item behind a test attribute blanked in both.
struct Source {
    code: Vec<char>,
    coded: Vec<char>,
    /// The modules that a test attribute declares by `mod name;`, with their `#[path]` where one
    /// is given.
    test_modules: Vec<(String, Option<String>)>,
}

impl Source {
    fn read(text: &str) -> Self {
        let mut code: Vec<char> = blanked(text, true).chars().collect();
        let mut coded: Vec<char> = blanked(text, false).chars().collect();
        let mut test_modules = Vec::new();
        let mut i = 0;
        while i + 1 < code.len() {
            if code[i] != '#' || code[i + 1] != '[' {
                i += 1;
                continue;
            }
            let end = attribute_end(&code, i);
            let attribute: String = code[i..end].iter().collect();
            if !for_tests(&attribute) {
                i = end;
                continue;
            }
            // The item after the run of attributes that holds this one.
            let mut start = end;
            let mut path = None;
            loop {
                while start < code.len() && code[start].is_whitespace() {
                    start += 1;
                }
                if code.get(start) == Some(&'#') && code.get(start + 1) == Some(&'[') {
                    let next = attribute_end(&code, start);
                    let original: String = coded[start..next].iter().collect();
                    if let Some(value) = original
                        .strip_prefix("#[path")
                        .and_then(|rest| rest.split('"').nth(1))
                    {
                        path = Some(value.to_owned());
                    }
                    start = next;
                } else {
                    break;
                }
            }
            let stop = item_end(&code, start);
            let item: String = code[start..stop].iter().collect();
            let words: Vec<&str> = item.split_whitespace().collect();
            if let Some(at) = words.iter().position(|word| *word == "mod")
                && let Some(name) = words.get(at + 1)
                && let Some(name) = name.strip_suffix(';')
            {
                test_modules.push((name.to_owned(), path));
            }
            for at in i..stop {
                if code[at] != '\n' {
                    code[at] = ' ';
                    coded[at] = ' ';
                }
            }
            i = stop;
        }
        Self {
            code,
            coded,
            test_modules,
        }
    }

    /// Each function of the file with its name, the line it starts at, its signature, and its
    /// body in both readings.
    fn functions(&self) -> Vec<Function> {
        let text: String = self.code.iter().collect();
        let mut found = Vec::new();
        let bytes = text.as_bytes();
        for (at, _) in text.match_indices("fn ") {
            if at.checked_sub(1).is_some_and(|before| {
                bytes[before].is_ascii_alphanumeric() || bytes[before] == b'_'
            }) {
                continue;
            }
            // `text` and `self.code` agree on offsets where the file is ASCII; a file that is not
            // counts its offsets in chars, so the offset is taken again in chars.
            let at = text[..at].chars().count();
            let name: String = self.code[at + 3..]
                .iter()
                .skip_while(|c| c.is_whitespace())
                .take_while(|c| c.is_alphanumeric() || **c == '_')
                .collect();
            let mut depth = 0usize;
            let mut open = None;
            for (i, c) in self.code.iter().enumerate().skip(at) {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth = depth.saturating_sub(1),
                    ';' if depth == 0 => break,
                    '{' if depth == 0 => {
                        open = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(open) = open else { continue };
            let close = item_end(&self.code, open);
            let line = self.code[..at].iter().filter(|c| **c == '\n').count() + 1;
            found.push(Function {
                name,
                line,
                signature: self.code[at..open].iter().collect(),
                code: self.code[open..close].iter().collect(),
                coded: self.coded[open..close].iter().collect(),
            });
        }
        found
    }

    /// Whether the word `FILE` of this file is the name of the journal file: `relative` is a
    /// module of `zone_store::journal`, or a `use` of the file imports it.
    fn journal_file_word(&self, relative: &str) -> bool {
        if relative == "crates/zone-store/src/journal.rs"
            || relative.starts_with("crates/zone-store/src/journal/")
        {
            return true;
        }
        let text: String = self.code.iter().collect();
        text.match_indices("use ").any(|(at, _)| {
            let statement = &text[at..text[at..].find(';').map_or(text.len(), |end| at + end)];
            statement.contains("journal") && has_word(statement, "FILE")
        })
    }
}

/// Whether the body `coded`, with its strings, names a journal path, where `file_word` says that
/// the word `FILE` names one.
fn names_journal(coded: &str, file_word: bool) -> bool {
    coded.contains("journal::FILE")
        || (file_word && has_word(coded, "FILE"))
        || has_word(coded, "PRUNED")
        || coded.contains("self.old")
        || coded.contains("\"updates.jnl")
        || coded.contains("journal_path(")
}

/// The opens of the body `code`, with its strings blanked, each with its count: the calls of
/// [`OPENS`], and each name of `wrappers`, the functions of the file that open a path.
fn opens(code: &str, wrappers: &[String]) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    for open in OPENS {
        let count = code.matches(open).count();
        if count > 0 {
            found.insert(open.to_owned(), count);
        }
    }
    for wrapper in wrappers {
        let count = word_count(code, wrapper);
        if count > 0 {
            found.insert(wrapper.clone(), count);
        }
    }
    found
}

/// How many times `text` holds `word` with no letter, digit or `_` on either side.
fn word_count(text: &str, word: &str) -> usize {
    let bytes = text.as_bytes();
    let inside = |at: usize| {
        bytes
            .get(at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    };
    text.match_indices(word)
        .filter(|(at, _)| !at.checked_sub(1).is_some_and(inside) && !inside(at + word.len()))
        .count()
}

/// A function that names a journal path and opens a file: its name, its line and its opens.
type Suspect = (String, usize, BTreeMap<String, usize>);

/// The functions of `text`, the source of the file at `relative`, that name a journal path and
/// open a file, by name and line, with their opens. A function of the file whose signature takes a
/// path and whose body opens one is a wrapper of an open, and a call of it is an open too.
fn suspects(relative: &str, text: &str) -> Vec<Suspect> {
    let source = Source::read(text);
    let file_word = source.journal_file_word(relative);
    let functions = source.functions();
    let wrappers: Vec<String> = functions
        .iter()
        .filter(|function| function.signature.contains("Path"))
        .filter(|function| !opens(&function.code, &[]).is_empty())
        .map(|function| function.name.clone())
        .collect();
    functions
        .into_iter()
        .filter(|function| names_journal(&function.coded, file_word))
        .filter_map(|function| {
            let found = opens(&function.code, &wrappers);
            (!found.is_empty()).then_some((function.name, function.line, found))
        })
        .collect()
}

/// Why the opens `found` of the function `name` of the file `relative` fail, where they do: no
/// entry of `allowed` names the function, or its entry names other opens.
fn verdict(
    relative: &str,
    name: &str,
    found: &BTreeMap<String, usize>,
    allowed: &[Allowed],
) -> Result<usize, String> {
    let Some(at) = allowed
        .iter()
        .position(|(file, function, _, _)| *file == relative && *function == name)
    else {
        return Err("no entry of ALLOWED".to_owned());
    };
    let listed: BTreeMap<String, usize> = allowed[at]
        .2
        .iter()
        .map(|(open, count)| ((*open).to_owned(), *count))
        .collect();
    match &listed == found {
        true => Ok(at),
        false => Err(format!("opens {found:?}, and ALLOWED lists {listed:?}")),
    }
}

/// Every Rust file below `directory`.
fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The folder that holds the child modules of the module of `file`.
fn children_of(file: &Path) -> PathBuf {
    let parent = file.parent().unwrap();
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some("lib" | "main" | "mod") => parent.to_path_buf(),
        Some(stem) => parent.join(stem),
        None => parent.to_path_buf(),
    }
}

#[test]
fn no_journal_opens_by_its_path_outside_the_held_open() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for tree in TREES {
        rust_files(&root.join(tree), &mut files);
    }
    files.sort();
    // The files and folders that only a test builds, from the declarations of their parents.
    let mut for_tests: Vec<PathBuf> = Vec::new();
    for file in &files {
        let source = Source::read(&std::fs::read_to_string(file).unwrap());
        for (name, path) in source.test_modules {
            match path {
                Some(path) => for_tests.push(file.parent().unwrap().join(path)),
                None => {
                    let children = children_of(file);
                    for_tests.push(children.join(format!("{name}.rs")));
                    for_tests.push(children.join(&name));
                }
            }
        }
    }
    let normal = |path: &Path| -> PathBuf {
        let mut out = PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other),
            }
        }
        out
    };
    let for_tests: Vec<PathBuf> = for_tests.iter().map(|path| normal(path)).collect();
    let mut failed = Vec::new();
    let mut allowed_met = BTreeSet::new();
    let mut scanned = 0;
    for file in &files {
        let file = normal(file);
        let relative = file
            .strip_prefix(normal(&root))
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let only_tests = for_tests.iter().any(|test| file.starts_with(test))
            || relative.split('/').any(|part| part == "tests")
            || relative.ends_with("/tests.rs")
            || relative.ends_with("_tests.rs");
        if only_tests || relative == HELD {
            continue;
        }
        scanned += 1;
        for (name, line, found) in suspects(&relative, &std::fs::read_to_string(&file).unwrap()) {
            match verdict(&relative, &name, &found, ALLOWED) {
                Ok(at) => {
                    allowed_met.insert(at);
                }
                Err(why) => failed.push(format!("{relative}:{line} fn {name}: {why}")),
            }
        }
    }
    assert!(scanned > 100, "the scan read {scanned} files");
    assert!(
        failed.is_empty(),
        "these functions name a journal path and open a file outside held.rs; open the journal \
         through zone_store::journal::held, or list the function in ALLOWED with the reason:\n{}",
        failed.join("\n")
    );
    let stale: Vec<_> = ALLOWED
        .iter()
        .enumerate()
        .filter(|(at, _)| !allowed_met.contains(at))
        .map(|(_, (file, name, _, _))| (file, name))
        .collect();
    assert!(stale.is_empty(), "stale entries of ALLOWED: {stale:?}");
}

#[test]
fn the_scan_finds_an_open_of_a_journal_path_and_passes_over_a_test() {
    let source = r#"
use zone_store::journal::FILE;

fn reads(zones: &Path) -> Vec<u8> {
    // A comment that names File::open( and FILE.
    let path = zones.join("a").join(FILE);
    std::fs::read(&path).unwrap()
}

fn opens_new(directory: &Path) {
    let _ = std::fs::File::open(directory.join("updates.jnl.new"));
}

fn gauge(&self) {
    let _ = std::fs::File::open(self.journal_path(zone));
}

fn names_alone(zones: &Path) -> PathBuf {
    let text = "File::open(";
    zones.join(FILE)
}

fn opens_alone(path: &Path) {
    let _ = std::fs::read(path);
}

#[cfg(test)]
fn for_a_test(zones: &Path) {
    let _ = std::fs::read(zones.join(FILE));
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn hook(zones: &Path) {
    let _ = std::fs::read(zones.join(FILE));
}

#[cfg(not(test))]
fn built(zones: &Path) {
    let _ = std::fs::read(zones.join(FILE));
}

fn with_a_test_statement(zones: &Path) {
    #[cfg(test)]
    let _ = std::fs::read(zones.join(FILE));
}

#[cfg(test)]
mod tests;
"#;
    let found: Vec<String> = suspects("crates/config/src/x.rs", source)
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    // `hook` is behind `cfg(any(test, ...))`, which builds outside a test too.
    assert_eq!(found, ["reads", "opens_new", "gauge", "hook", "built"]);
    assert_eq!(
        Source::read(source).test_modules,
        [("tests".to_owned(), None)]
    );
    // A file whose `FILE` is not the journal's names no journal path by the word.
    let other = "pub const FILE: &str = \"blocking.toml\";\nfn read(root: &Path) { let _ = std::fs::read(root.join(FILE)); }\n";
    assert!(suspects("crates/config/src/blocking.rs", other).is_empty());
    assert_eq!(
        suspects("crates/zone-store/src/journal/rewrite.rs", other).len(),
        1
    );
}

/// An allowed function passes with the opens that its entry lists, and fails where it gains
/// another, such as a read of the journal by its path, or one more of the same. A function of the
/// file that opens a path is an open where another function names it, and so are `PRUNED` and
/// `self.old` names of a journal.
#[test]
fn an_allowed_function_fails_where_it_gains_an_open() {
    const LISTED: &[Allowed] = &[(
        "crates/zone-store/src/journal.rs",
        "make",
        &[("OpenOptions", 1), (".open(", 1)],
        "a test",
    )];
    let verdicts = |source: &str| -> Vec<Result<usize, String>> {
        suspects("crates/zone-store/src/journal.rs", source)
            .into_iter()
            .map(|(name, _, found)| {
                verdict("crates/zone-store/src/journal.rs", &name, &found, LISTED)
            })
            .collect()
    };
    let allowed = "fn make(zones: &Path) {\n    let path = zones.join(FILE);\n    let _ = OpenOptions::new().create_new(true).open(&path);\n}\n";
    assert_eq!(verdicts(allowed), [Ok(0)]);
    let gained = "fn make(zones: &Path) {\n    let path = zones.join(FILE);\n    let _ = OpenOptions::new().create_new(true).open(&path);\n    let _ = std::fs::read(zones.join(FILE));\n}\n";
    assert!(matches!(verdicts(gained).as_slice(), [Err(why)] if why.contains("fs::read(")));
    let twice = "fn make(zones: &Path) {\n    let path = zones.join(FILE);\n    let _ = OpenOptions::new().create_new(true).open(&path);\n    let _ = OpenOptions::new().read(true).open(&path);\n}\n";
    assert!(matches!(verdicts(twice).as_slice(), [Err(_)]));
    let wrapped = "fn scan(path: &Path) -> std::io::Result<File> {\n    File::open(path)\n}\nfn check(&self) {\n    let _ = scan(&self.old);\n}\nfn copy(&self) {\n    let _ = self.file.check(scan);\n    let _ = PRUNED;\n}\n";
    let found: Vec<(String, Vec<String>)> = suspects("crates/config/src/x.rs", wrapped)
        .into_iter()
        .map(|(name, _, found)| (name, found.into_keys().collect()))
        .collect();
    assert_eq!(
        found,
        [
            ("check".to_owned(), vec!["scan".to_owned()]),
            ("copy".to_owned(), vec!["scan".to_owned()]),
        ]
    );
}
