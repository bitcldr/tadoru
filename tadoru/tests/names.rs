//! A type name that two crates share stays rare, and each one that exists is in the baseline.
//!
//! A text search or "go to type" for a shared name finds two types. A short name inside its own
//! module is the style of the project, so this test refuses only the three places where a shared
//! name costs a reader most:
//!
//! - `root`: two library crates define a type of one name and export it at their roots.
//! - `alias`: a `use .. as ..` of production code renames a type whose name has two or more
//!   definitions, so the reader learns a third name.
//! - `query`: `pipeline` defines a type under a name that `resolver` exports at its root. The two
//!   crates are the path of a query, which a reader follows from one to the other.
//!
//! A glob re-export at the root of a crate is refused too, because it hides what the crate exports.
//!
//! `names/baseline.tsv` holds the names of today. A name that is not in it fails, and so does a row
//! that is no longer true. The test reads the sources as text through the structure that the test
//! `hook_gates` reads, so it sees no type that a macro makes, and it says nothing of test code.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
#[path = "hook_gates/structure.rs"]
mod structure;

use structure::{File, Frame, Item};

const BASELINE: &str = "tests/names/baseline.tsv";

/// How a reader writes the baseline again.
const WRITE: &str = "TADORU_WRITE_NAMES_BASELINE=1 cargo test -p tadoru --test names \
                     the_shared_names_are_those_of_the_baseline";

/// What the rules found in the sources.
#[derive(Default)]
struct Found {
    /// Each row of the baseline, with what its author does about it.
    rows: BTreeMap<String, String>,
    /// The glob re-exports at the root of a crate, which no baseline can hold.
    globs: Vec<String>,
}

/// One path of a `use`: its segments, and the name after `as`.
struct UsePath {
    segments: Vec<String>,
    alias: Option<String>,
}

impl UsePath {
    /// The type that the path names, or `None` for a module, a function or a variant of an enum.
    fn type_name(&self) -> Option<&str> {
        let upper = |name: &String| name.starts_with(|c: char| c.is_ascii_uppercase());
        let (last, before) = self.segments.split_last()?;
        (upper(last) && !before.last().is_some_and(upper)).then_some(last)
    }
}

fn paths(item: &Item) -> Vec<UsePath> {
    structure::use_paths(&item.header)
        .iter()
        .map(|path| {
            let (path, alias) = match path.split_once(" as ") {
                Some((path, alias)) => (path, Some(alias.trim().to_owned())),
                None => (path.as_str(), None),
            };
            UsePath {
                segments: path
                    .split("::")
                    .map(|segment| segment.trim().to_owned())
                    .filter(|segment| !segment.is_empty())
                    .collect(),
                alias,
            }
        })
        .collect()
}

/// The name of the crate of `file` in a path: `query_log` for `crates/query-log`.
fn crate_name(file: &File) -> String {
    let directory = file.krate();
    match directory.trim_start_matches("crates/") {
        "core" => String::from("tadoru_core"),
        name => name.replace('-', "_"),
    }
}

/// Whether production code holds the item. A folder `tests` of `src` holds tests alone, and the
/// structure does not follow the `#[path = "../tests/.."]` that names some of its files.
fn in_production(file: &File, item: &Item) -> bool {
    let in_tests = file.test_tree || file.shown.contains("/tests/");
    !in_tests && !structure::test_only(&file.gates_of(&item.around, &item.own))
}

/// Whether the item defines a type. A `type` of a trait or of an `impl` is no name of its own.
fn defines_a_type(item: &Item) -> bool {
    matches!(item.kind.as_str(), "struct" | "enum" | "union" | "trait")
        || item.kind == "type"
            && item
                .around
                .last()
                .is_none_or(|open| open.frame != Frame::Type)
}

fn found(files: &[File]) -> Found {
    let mut out = Found::default();
    let crates: BTreeSet<String> = files.iter().map(crate_name).collect();
    let items = || {
        files.iter().flat_map(|file| {
            let kept = file.source.items.iter();
            kept.filter(|item| in_production(file, item))
                .map(move |item| (file, item))
        })
    };
    // Each type name, with the crate and the place of each of its definitions.
    let mut defined: BTreeMap<&str, Vec<(String, String)>> = BTreeMap::new();
    let mut modules: BTreeSet<(String, &str)> = BTreeSet::new();
    for (file, item) in items() {
        let place = format!("{}:{}", file.shown, item.line);
        if defines_a_type(item) {
            let held = defined.entry(&item.name).or_default();
            held.push((crate_name(file), place));
        } else if item.kind == "mod" {
            modules.insert((crate_name(file), &item.name));
        }
    }
    let places = |name: &str, of: Option<&str>| -> String {
        let all = defined.get(name).into_iter().flatten();
        let mut shown: Vec<&str> = all
            .filter(|(krate, _)| of.is_none_or(|of| of == krate))
            .map(|(_, place)| place.as_str())
            .collect();
        let more = shown.len().saturating_sub(4);
        shown.truncate(4);
        match more {
            0 => shown.join(", "),
            _ => format!("{} and {more} more", shown.join(", ")),
        }
    };

    // Each name at the root of a library, with the crates that export a type of their own there.
    let mut exported: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut of_resolver: BTreeSet<String> = BTreeSet::new();
    for (file, item) in items() {
        let krate = crate_name(file);
        let at_root = file.shown.ends_with("/src/lib.rs") && item.around.is_empty();
        if at_root && item.public && defines_a_type(item) {
            let crates = exported.entry(item.name.clone()).or_default();
            crates.insert(krate.clone());
            if krate == "resolver" {
                of_resolver.insert(item.name.clone());
            }
        }
        if item.kind != "use" {
            continue;
        }
        for path in paths(item) {
            let first = path.segments.first().map_or("", String::as_str);
            if at_root && item.public && path.segments.last().is_some_and(|last| last == "*") {
                out.globs.push(format!(
                    "{}:{}: `pub use {}`",
                    file.shown,
                    item.line,
                    path.segments.join("::")
                ));
            }
            let Some(name) = path.type_name() else {
                continue;
            };
            let definitions = defined.get(name).map_or(&[][..], Vec::as_slice);
            if at_root && item.public {
                let shown = path.alias.as_deref().unwrap_or(name);
                if krate == "resolver" {
                    of_resolver.insert(shown.to_owned());
                }
                let of_another = first != krate && crates.contains(first);
                if !of_another && definitions.iter().any(|(of, _)| *of == krate) {
                    let crates = exported.entry(shown.to_owned()).or_default();
                    crates.insert(krate.clone());
                }
            }
            // A path of a crate outside the repository renames no type of the repository.
            let local = matches!(first, "crate" | "self" | "super")
                || path.segments.len() == 1
                || crates.contains(first)
                || modules.contains(&(krate.clone(), first));
            if let Some(alias) = path.alias.as_deref()
                && alias != "_"
                && local
                && definitions.len() > 1
            {
                let whole = path.segments.join("::");
                out.rows.insert(
                    format!("alias\t{}\t{whole} as {alias}", file.shown),
                    format!(
                        "{}:{} renames `{whole}` to `{alias}`, because {} types have the name \
                         `{name}` ({}). Give the type a name of its own where it is defined, and \
                         take the `as` out.",
                        file.shown,
                        item.line,
                        definitions.len(),
                        places(name, None)
                    ),
                );
            }
        }
    }
    for (name, crates) in exported.iter().filter(|(_, crates)| crates.len() > 1) {
        let crates: Vec<&str> = crates.iter().map(String::as_str).collect();
        let whose: Vec<String> = crates
            .iter()
            .map(|krate| format!("`{krate}` ({})", places(name, Some(krate))))
            .collect();
        out.rows.insert(
            format!("root\t{name}\t{}", crates.join(" ")),
            format!(
                "the crates {} each export a type `{name}` of their own at their roots. Give the \
                 new one a name of its own.",
                whose.join(" and ")
            ),
        );
    }
    for name in &of_resolver {
        let held = places(name, Some("pipeline"));
        if !held.is_empty() {
            out.rows.insert(
                format!("query\t{name}"),
                format!(
                    "`pipeline` defines a type `{name}` ({held}), and `resolver` exports that name \
                     at its root. Give the new one of the two a name of its own."
                ),
            );
        }
    }
    out
}

/// What is wrong with the names of `found` beside the rows of the baseline, as a text that says
/// what to do, or `None` where each row is held and each held row is true.
fn problem(found: &Found, held: &str) -> Option<String> {
    let held: BTreeSet<&str> = held.lines().collect();
    let mut out = String::new();
    for glob in &found.globs {
        out += &format!(
            "- {glob} hides the names that the crate exports. Name each one. The baseline cannot \
             hold this.\n"
        );
    }
    for (row, advice) in &found.rows {
        if !held.contains(row.as_str()) {
            out += &format!("- new row `{}`: {advice}\n", row.replace('\t', " | "));
        }
    }
    for row in held.iter().filter(|row| !found.rows.contains_key(**row)) {
        out += &format!(
            "- the row `{}` is no longer true, so it goes out of the baseline.\n",
            row.replace('\t', " | ")
        );
    }
    (!out.is_empty()).then(|| {
        format!(
            "the shared type names differ from tadoru/{BASELINE}:\n{out}Where a row goes, or a new \
             one is meant, write the baseline again and let the review read it:\n  {WRITE}"
        )
    })
}

#[test]
fn the_shared_names_are_those_of_the_baseline() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = structure::tree(&here.join(".."));
    assert!(files.len() > 100, "found {} files", files.len());
    let found = found(&files);
    let path = here.join(BASELINE);
    if std::env::var_os("TADORU_WRITE_NAMES_BASELINE").is_some() {
        assert_eq!(found.globs, Vec::<String>::new(), "no baseline holds these");
        let rows: Vec<&str> = found.rows.keys().map(String::as_str).collect();
        fs::write(&path, rows.join("\n") + "\n").expect("the baseline is written");
        return;
    }
    let held = fs::read_to_string(&path).expect("the baseline of the names");
    if let Some(problem) = problem(&found, &held) {
        panic!("{problem}");
    }
}

/// The names that the rules find in the sources, each a path and a text.
fn found_in(sources: &[(&str, &str)]) -> Found {
    let files: Vec<File> = sources
        .iter()
        .map(|(shown, source)| File {
            shown: (*shown).to_owned(),
            source: structure::scan(source),
            gates: Vec::new(),
            modules: Vec::new(),
            test_tree: structure::test_source(shown),
        })
        .collect();
    found(&files)
}

fn rows(sources: &[(&str, &str)]) -> Vec<String> {
    found_in(sources).rows.into_keys().collect()
}

#[test]
fn a_type_that_two_crates_export_at_their_roots_is_found() {
    let a = "mod inner;\npub use inner::{Shared, helper};\n";
    let inner = ("crates/a/src/inner.rs", "pub struct Shared;\n");
    let b = ("crates/b/src/lib.rs", "pub enum Shared { One }\n");
    let first = ("crates/a/src/lib.rs", a);
    assert_eq!(rows(&[first, inner, b]), ["root\tShared\ta b"]);
    // Another name at the root of `b` for a type of its own is the name that counts.
    let renamed = "mod own;\npub use own::Plain as Shared;\n";
    let own = ("crates/b/src/own.rs", "pub struct Plain;\n");
    let second = ("crates/b/src/lib.rs", renamed);
    assert_eq!(rows(&[first, inner, second, own]), ["root\tShared\ta b"]);
    // The type of `a` passed on, a type that stays inside its crate, and a test are no such name.
    for quiet in [
        "pub use a::Shared;\n",
        "pub(crate) struct Shared;\n",
        "mod own { struct Shared; }\npub use a::Shared;\n",
        "#[cfg(test)]\npub struct Shared;\n",
        "pub mod deep { pub struct Shared; }\n",
        "// pub struct Shared;\nconst TEXT: &str = \"; pub struct Shared;\";\n",
    ] {
        let quiet = ("crates/b/src/lib.rs", quiet);
        assert_eq!(rows(&[first, inner, quiet]), [""; 0], "{quiet:?}");
    }
}

#[test]
fn an_alias_of_a_name_with_two_definitions_is_found() {
    let base = "mod one { pub struct Kind; pub struct Alone; pub enum Side { Kind } }\n\
                mod two { pub struct Kind; }\n";
    let row = "alias\tcrates/a/src/lib.rs\tone::Kind as Other";
    let with = |line: &str| rows(&[("crates/a/src/lib.rs", &format!("{base}{line}\n"))]);
    assert_eq!(with("use one::{Alone, Kind as Other};"), [row]);
    assert_eq!(with("fn f() { use one::Kind as Other; }"), [row]);
    let test = (
        "crates/a/src/tests/deep.rs",
        "use crate::one::Kind as Other;\n",
    );
    assert_eq!(rows(&[("crates/a/src/lib.rs", base), test]), [""; 0]);
    for quiet in [
        "use one::Kind;",
        "use one::Alone as Other;",
        "use one::Side::Kind as Other;",
        "use one::Kind as _;",
        "use outside::Kind as Other;",
        "#[cfg(test)]\nmod tests { use super::one::Kind as Other; }",
    ] {
        assert_eq!(with(quiet), [""; 0], "{quiet}");
    }
}

#[test]
fn a_name_of_pipeline_that_resolver_exports_is_found() {
    let resolver = "mod step;\npub use step::Step;\npub struct Whole;\nstruct Inside;\n";
    let resolver = ("crates/resolver/src/lib.rs", resolver);
    let of = |source: &str| rows(&[resolver, ("crates/pipeline/src/book.rs", source)]);
    assert_eq!(of("struct Step;\n"), ["query\tStep"]);
    assert_eq!(of("fn f() { enum Whole {} }\n"), ["query\tWhole"]);
    assert_eq!(of("struct Inside;\nstruct Mine;\n"), [""; 0]);
    assert_eq!(of("#[cfg(test)]\nstruct Step;\n"), [""; 0]);
    assert_eq!(of("impl Iterator for Mine { type Step = u8; }\n"), [""; 0]);
}

/// The text of a failure names the row, the crates, what to do and the command.
#[test]
fn a_glob_a_new_row_and_a_stale_row_fail_with_what_to_do() {
    let sources = [
        (
            "crates/a/src/lib.rs",
            "pub use inner::*;\npub struct Shared;\n",
        ),
        ("crates/b/src/lib.rs", "pub struct Shared;\n"),
    ];
    let whole = found_in(&sources);
    let text = problem(&whole, "query\tGone\n").expect("three problems");
    for part in [
        "crates/a/src/lib.rs:1: `pub use inner::*` hides",
        "new row `root | Shared | a b`",
        "`a` (crates/a/src/lib.rs:2) and `b` (crates/b/src/lib.rs:1)",
        "the row `query | Gone` is no longer true",
        WRITE,
    ] {
        assert!(text.contains(part), "no `{part}` in:\n{text}");
    }
    let plain = found_in(&[sources[1], ("crates/c/src/lib.rs", "pub struct Shared;\n")]);
    assert_eq!(problem(&plain, "root\tShared\tb c\n"), None);
}

/// The Rust files under `directory`, but not the build output or the fuzz workspaces. The
/// structure asks its parent for this and for [`lex`].
fn collect(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let (path, name) = (entry.path(), entry.file_name());
        if path.is_dir() {
            if name != "target" && name != "fuzz" {
                collect(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

/// How the lexer sees a byte of the source.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Code,
    /// A string or a char literal, with its quotes.
    Literal,
}

/// `source` without its comments, and the kind of each byte of the result. The newlines of a
/// comment stay, so a line number is still the line of the source.
fn lex(source: &str) -> (String, Vec<Kind>) {
    let (mut flat, mut kinds) = (String::with_capacity(source.len()), Vec::new());
    let mut rest = source;
    // Plain code runs up to the next byte that can open a comment or a literal.
    while let Some(run) = rest.bytes().position(|b| matches!(b, b'/' | b'"' | b'\'')) {
        flat.push_str(&rest[..run]);
        kinds.resize(flat.len(), Kind::Code);
        rest = &rest[run..];
        let line = rest.starts_with("//");
        if line || rest.starts_with("/*") {
            let end = match line {
                true => rest.find('\n').unwrap_or(rest.len()),
                false => comment(rest),
            };
            let (gone, after) = rest.split_at(end);
            flat.push_str(&"\n".repeat(gone.matches('\n').count()));
            kinds.resize(flat.len(), Kind::Code);
            rest = after;
            continue;
        }
        let (end, kind) = literal(rest, &flat).map_or((1, Kind::Code), |end| (end, Kind::Literal));
        flat.push_str(&rest[..end]);
        kinds.resize(flat.len(), kind);
        rest = &rest[end..];
    }
    flat.push_str(rest);
    kinds.resize(flat.len(), Kind::Code);
    (flat, kinds)
}

/// The length of the block comment at the start of `text`, with the comments inside it.
fn comment(text: &str) -> usize {
    let (mut depth, mut at) = (0_usize, 0);
    while let Some(found) = text[at..].find(['/', '*']) {
        at += found;
        match text.as_bytes().get(at..at + 2) {
            Some(b"/*") => (depth, at) = (depth + 1, at + 2),
            Some(b"*/") => (depth, at) = (depth - 1, at + 2),
            _ => at += 1,
        }
        if depth == 0 {
            return at;
        }
    }
    text.len()
}

/// The length of the literal that the quote at the start of `text` opens after the code `before`,
/// or `None` where the quote opens a lifetime.
fn literal(text: &str, before: &str) -> Option<usize> {
    if let Some(body) = text.strip_prefix('"') {
        // The word before the hashes of a raw string is `r`, `br` or `cr`.
        let word = before.trim_end_matches('#');
        let last = word.rsplit(|c: char| !(c.is_alphanumeric() || c == '_'));
        if matches!(last.take(1).collect::<String>().as_str(), "r" | "br" | "cr") {
            let close = format!("\"{}", "#".repeat(before.len() - word.len()));
            let end = body.find(&close);
            return Some(end.map_or(text.len(), |at| 1 + at + close.len()));
        }
        let mut bytes = text.bytes().enumerate().skip(1);
        while let Some((at, byte)) = bytes.next() {
            match byte {
                b'\\' => {
                    bytes.next();
                }
                b'"' => return Some(at + 1),
                _ => {}
            }
        }
        return Some(text.len());
    }
    // The first char after the quote, or the one after a `\`, can be a quote and closes nothing.
    let escaped = text.starts_with("'\\");
    let held = text.chars().nth(1 + usize::from(escaped))?.len_utf8() + usize::from(escaped);
    let close = 1 + held + text.get(1 + held..)?.find('\'')?;
    (escaped || close == 1 + held).then_some(close + 1)
}

/// The lexer leaves the code beside a comment and a literal in its place. Breaks: a lifetime read
/// as a char, a raw string read as a plain one, and a comment that ends at its first `*/`.
#[test]
fn the_lexer_tells_code_from_comments_and_literals() {
    let source = "a::<'x>('\"', '\\'', 'é', '\\u{e9}') /* 1 /* 2 */\n3 */ \
                  b(r#\"c\" // \"#, \"\\\"d\") // e\nf";
    let (flat, kinds) = lex(source);
    let code: String = flat
        .char_indices()
        .map(|(at, c)| if kinds[at] == Kind::Code { c } else { '.' })
        .collect();
    assert_eq!(
        code,
        "a::<'x>(..., ...., ..., ........) \n b(r#........., .....) \nf"
    );
}
