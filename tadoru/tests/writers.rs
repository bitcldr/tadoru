//! Which crate can name each write of the files of the zones.
//!
//! `zone-store` holds the journal of each zone, `stub.zone` and `aging.clock`, and the rule of the
//! state root says who calls its writes. `config` calls every write of a journal, under its gate or
//! with the server stopped. Outside `config` and `zone-store` a file can name only the listed reads
//! of the journal. The refresh task of `tasks` writes `stub.zone`, and the zone clock writes
//! `aging.clock`, which the binary also resumes with the server stopped.
//!
//! The test reads every Rust file of `crates/`, `tadoru/` and `xtask/`, with its comments and the
//! text of its strings blanked, and expands each path that starts at `zone_store`, with its braces.
//! A path fails where:
//!
//! - it is in a file outside `crates/config/` and `crates/zone-store/`, and it names a part of the
//!   journal that `JOURNAL_READS` does not list;
//! - it names a write of `stub.zone` or of `aging.clock` in a file that no entry of `WRITES` lets;
//! - it names a module of the crate alone, a glob, the crate alone, or the crate under another name
//!   (`zone_store as`), because each lets a later line name a write that the scan cannot see;
//! - it names a module of the crate that no rule covers.
//!
//! The manifests are read too: only `config`, `api`, `tasks` and the binary take the crate, and none
//! takes it under another name. Each entry of `WRITES` must be named by a file that it lets, so the
//! list does not outlive a caller. The scan reads names. A write that goes through a method of a
//! value that a function returned has no name to find, so the clock that a route resumes is held by
//! the capability that the binary hands over, and the names that build a clock are in `WRITES`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The trees whose crates the scan reads, below the root of the repository.
const TREES: [&str; 3] = ["crates", "tadoru", "xtask"];

/// The directories whose files may name any item of the crate: the crate that calls the writes of
/// a journal, and the crate itself.
const OWNERS: [&str; 2] = ["crates/config/", "crates/zone-store/"];

/// The crates that take `zone-store` in a manifest, as the directory of each.
const TAKERS: [&str; 4] = ["crates/config", "crates/api", "crates/tasks", "tadoru"];

/// The items of `zone_store::journal` that a file outside the owners can name: the name of the
/// file, and the reads of the zones that a restore froze. Each is a read.
const JOURNAL_READS: [&str; 4] = ["FILE", "frozen_zones", "FrozenJournal", "FrozenAtRestore"];

/// The modules and the items of the crate with nothing to write, which any file can name: the two
/// modes of a file, the folder of the zones, and the names of the metrics.
const FREE: [&str; 4] = ["CONFIG_FILE_MODE", "DIRECTORY_MODE", "zones", "telemetry"];

/// A write of `stub.zone` or of `aging.clock`: the module, the item, and each place that may name
/// it as the start of a path of a file, with its reason. The path of a place ends with a directory
/// slash or is a file.
type Write = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// The writes of the files that a module of the crate holds besides the journal. A name of the
/// module that is not here is a read or a value, and any file can name it.
const WRITES: &[Write] = &[
    (
        "learned_stubs",
        "write",
        &[
            (
                "crates/tasks/",
                "the refresh task of the stubs, and the fixtures of its tests",
            ),
            (
                "tadoru/src/tests/expired_start.rs",
                "a fixture: a stub file that has expired, for the start of the server",
            ),
            (
                "tadoru/src/main.rs",
                "a fixture in its test module: the stub file of a start",
            ),
        ],
    ),
    (
        "learned_stubs",
        "remove",
        &[(
            "crates/tasks/",
            "the refresh task of the stubs, which clears the file of a zone",
        )],
    ),
    (
        "learned_stubs",
        "remove_all_but",
        &[(
            "crates/tasks/",
            "the refresh task of the stubs, which clears the files of the zones gone",
        )],
    ),
    (
        "zone_clock",
        "write",
        &[], // no crate outside the owners: the clock writes the file through its own methods
    ),
    (
        "zone_clock",
        "resume_stopped",
        &[
            (
                "tadoru/src/cli.rs",
                "`resume` of the command line, with the server stopped",
            ),
            ("tadoru/src/cli/tests/", "the tests of that command"),
        ],
    ),
    (
        "zone_clock",
        "ZoneClock",
        &[
            (
                "crates/tasks/",
                "the zone clock task, which starts the clock and ticks it",
            ),
            (
                "crates/api/src/zone_clock_resume/tests.rs",
                "a fixture: a held clock for the route that resumes it",
            ),
            (
                "tadoru/src/cli/tests/",
                "a fixture: a clock for the tests of a restore",
            ),
        ],
    ),
    (
        "zone_clock",
        "Stored",
        &[(
            "crates/tasks/",
            "the zone clock task and its tests, which build the file it writes",
        )],
    ),
];

/// Every Rust file below the trees of the scan, as a path from the root of the repository with
/// forward slashes, and its text.
fn files(root: &Path) -> Vec<(String, String)> {
    fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if entry.file_name() != "target" {
                    walk(&path, found);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    for tree in TREES {
        walk(&root.join(tree), &mut found);
    }
    found
        .into_iter()
        .map(|path| {
            let shown = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            (shown, fs::read_to_string(&path).expect("a Rust file"))
        })
        .collect()
}

/// `source` with each comment and the text of each string or character literal replaced by
/// spaces, newlines kept, so a path in a comment or in a string is not read as code. A raw string
/// ends at its own number of hashes, and a block comment may nest.
fn code(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        if c == '/' && next == Some('/') {
            while at < chars.len() && chars[at] != '\n' {
                out.push(' ');
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while at < chars.len() {
                if chars[at] == '/' && chars.get(at + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    at += 2;
                } else if chars[at] == '*' && chars.get(at + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(chars[at]));
                    at += 1;
                }
            }
        } else if c == 'r' && matches!(next, Some('"' | '#')) && !prev_is_ident(&chars, at) {
            let mut hashes = 0;
            let mut end = at + 1;
            while chars.get(end) == Some(&'#') {
                hashes += 1;
                end += 1;
            }
            if chars.get(end) == Some(&'"') {
                end += 1;
                let closing: Vec<char> = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                while end < chars.len() && chars[end..].get(..closing.len()) != Some(&closing[..]) {
                    end += 1;
                }
                end = (end + closing.len()).min(chars.len());
                out.extend(chars[at..end].iter().map(|c| blank(*c)));
                at = end;
            } else {
                out.push(c);
                at += 1;
            }
        } else if c == '"' {
            out.push(' ');
            at += 1;
            while at < chars.len() && chars[at] != '"' {
                if chars[at] == '\\' && at + 1 < chars.len() {
                    out.push(' ');
                    at += 1;
                }
                out.push(blank(chars[at]));
                at += 1;
            }
            out.push(' ');
            at += 1;
        } else if c == '\'' && is_char_literal(&chars, at) {
            let mut end = at + 1;
            while end < chars.len() && chars[end] != '\'' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            let end = (end + 1).min(chars.len());
            out.extend(chars[at..end].iter().map(|c| blank(*c)));
            at = end;
        } else {
            out.push(c);
            at += 1;
        }
    }
    out
}

/// Whether the character before `at` can end an identifier, so an `r` at `at` is part of a name.
fn prev_is_ident(chars: &[char], at: usize) -> bool {
    at > 0 && (chars[at - 1].is_alphanumeric() || chars[at - 1] == '_')
}

/// Whether the quote at `at` opens a character literal, not a lifetime: `'x'` or `'\..'`.
fn is_char_literal(chars: &[char], at: usize) -> bool {
    matches!(
        (chars.get(at + 1), chars.get(at + 2)),
        (Some('\\'), _) | (Some(_), Some('\''))
    )
}

/// A word of the code: an identifier or one punctuation mark of a path.
#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Mark(char),
}

/// The tokens of `code`: identifiers, and the marks `:` `{` `}` `,` `*`, and `;`. Other characters
/// split words and show as a `;`, which no path crosses.
fn tokens(code: &str) -> Vec<Token> {
    let mut found = Vec::new();
    let mut word = String::new();
    let flush = |word: &mut String, found: &mut Vec<Token>| {
        if !word.is_empty() {
            found.push(Token::Word(std::mem::take(word)));
        }
    };
    for c in code.chars() {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        flush(&mut word, &mut found);
        match c {
            ':' | '{' | '}' | ',' | '*' => found.push(Token::Mark(c)),
            c if c.is_whitespace() => {}
            _ => found.push(Token::Mark(';')),
        }
    }
    flush(&mut word, &mut found);
    found
}

/// What a use of the crate names, as paths below `zone_store`: a path of no segment is the crate
/// alone, a last segment `*` is a glob, and `as` after the crate is its rename (`"as"`).
fn named(code: &str) -> Vec<Vec<String>> {
    let tokens = tokens(code);
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if *token != Token::Word("zone_store".to_owned()) {
            continue;
        }
        // `a::zone_store` is a path of another crate or a module of this one.
        if at >= 2 && tokens[at - 1] == Token::Mark(':') && tokens[at - 2] == Token::Mark(':') {
            continue;
        }
        match tokens.get(at + 1) {
            Some(Token::Word(word)) if word == "as" => found.push(vec!["as".to_owned()]),
            Some(Token::Mark(':')) if tokens.get(at + 2) == Some(&Token::Mark(':')) => {
                let (paths, _) = tree(&tokens, at + 3, &[]);
                found.extend(paths);
            }
            _ => found.push(Vec::new()),
        }
    }
    found
}

/// The paths of the tree that starts at `at`, below `prefix`, and where it ends: a name, a name
/// with `::` and a tree, a glob, or a group in braces. A name renamed by `as` counts by its own
/// name.
fn tree(tokens: &[Token], mut at: usize, prefix: &[String]) -> (Vec<Vec<String>>, usize) {
    match tokens.get(at) {
        Some(Token::Mark('*')) => {
            let mut path = prefix.to_vec();
            path.push("*".to_owned());
            (vec![path], at + 1)
        }
        Some(Token::Mark('{')) => {
            let mut found = Vec::new();
            at += 1;
            while at < tokens.len() && tokens[at] != Token::Mark('}') {
                let (paths, end) = tree(tokens, at, prefix);
                found.extend(paths);
                at = end.max(at + 1);
                if tokens.get(at) == Some(&Token::Mark(',')) {
                    at += 1;
                }
            }
            (found, at + 1)
        }
        Some(Token::Word(word)) => {
            let mut path = prefix.to_vec();
            if word != "self" {
                path.push(word.clone());
            }
            at += 1;
            if tokens.get(at) == Some(&Token::Mark(':'))
                && tokens.get(at + 1) == Some(&Token::Mark(':'))
            {
                return tree(tokens, at + 2, &path);
            }
            if tokens.get(at) == Some(&Token::Word("as".to_owned())) {
                at += 2;
            }
            (vec![path], at)
        }
        _ => (Vec::new(), at + 1),
    }
}

/// Whether `shown` is in one of the owners, which may name anything.
fn owned(shown: &str) -> bool {
    OWNERS.iter().any(|owner| shown.starts_with(owner))
}

/// The writes of `WRITES` that a path names, as indexes: the path of the module and the item, or
/// the item as the last segment of a longer path of the module.
fn writes_named(path: &[String]) -> Vec<usize> {
    let [module, rest @ ..] = path else {
        return Vec::new();
    };
    WRITES
        .iter()
        .enumerate()
        .filter(|(_, (held, item, _))| held == module && rest.contains(&(*item).to_owned()))
        .map(|(index, _)| index)
        .collect()
}

/// The faults of the file `shown` with text `source`, each as a line of words, and the entries of
/// `WRITES` that it names under a place that lets it.
fn faults(shown: &str, source: &str, used: &mut BTreeSet<(usize, usize)>) -> Vec<String> {
    if owned(shown) {
        return Vec::new();
    }
    let mut bad = Vec::new();
    for path in named(&code(source)) {
        let text = path.join("::");
        match path.as_slice() {
            [] => bad.push(format!("{shown}: names the crate alone, `zone_store`")),
            [only] if only == "as" => {
                bad.push(format!(
                    "{shown}: names the crate under another name, `zone_store as`"
                ));
            }
            [first] if FREE.contains(&first.as_str()) => {}
            [first, ..] if FREE.contains(&first.as_str()) => {}
            [module] => bad.push(format!(
                "{shown}: names the module `{module}` alone, so a later line can name a write the \
                 scan cannot see. Name the item in full"
            )),
            [_, .., last] if last == "*" => {
                bad.push(format!("{shown}: names a glob, `zone_store::{text}`"));
            }
            [module, item, ..] if module == "journal" => {
                if !JOURNAL_READS.contains(&item.as_str()) {
                    bad.push(format!(
                        "{shown}: `zone_store::{text}` is not a read of the journal that \
                         JOURNAL_READS lists, and only `config` calls the writes of a journal"
                    ));
                }
            }
            [module, ..] if module == "learned_stubs" || module == "zone_clock" => {
                for index in writes_named(&path) {
                    let (_, item, places) = WRITES[index];
                    match places
                        .iter()
                        .position(|(place, _)| shown.starts_with(place))
                    {
                        Some(place) => {
                            used.insert((index, place));
                        }
                        None => bad.push(format!(
                            "{shown}: `zone_store::{text}` names the write `{item}`, which no \
                             entry of WRITES lets this file name"
                        )),
                    }
                }
            }
            [module, ..] => bad.push(format!(
                "{shown}: `zone_store::{text}` is in the module `{module}`, which no rule covers"
            )),
        }
    }
    bad
}

/// The faults of the manifest of `directory` (a path from the root), with text `manifest`: the
/// crate taken by a directory that is not in `TAKERS`, and the crate taken under another name.
fn manifest_faults(directory: &str, manifest: &str) -> Vec<String> {
    let table: toml::Table = manifest.parse().expect("a manifest");
    let mut scopes = vec![&table];
    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values().filter_map(toml::Value::as_table));
    }
    let mut bad = Vec::new();
    for scope in scopes {
        for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(entries) = scope.get(kind).and_then(toml::Value::as_table) else {
                continue;
            };
            for (key, value) in entries {
                let package = value.get("package").and_then(toml::Value::as_str);
                let takes = key == "zone-store" || package == Some("zone-store");
                if takes && key != "zone-store" {
                    bad.push(format!(
                        "{directory}: takes zone-store under the name `{key}`"
                    ));
                } else if takes && !TAKERS.contains(&directory.trim_end_matches("/fuzz")) {
                    bad.push(format!("{directory}: takes zone-store, which it may not"));
                }
            }
        }
    }
    bad
}

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Which crate can name each write: the whole tree, with the manifests, and each entry of
/// `WRITES` named by a file that it lets.
#[test]
fn only_the_listed_crates_name_the_writes_of_the_zone_files() {
    let files = files(&root());
    assert!(
        files.len() > 500,
        "found {} files, so the scan is wrong",
        files.len()
    );
    let mut used = BTreeSet::new();
    let mut bad = Vec::new();
    let mut naming = 0;
    for (shown, source) in &files {
        if !owned(shown) && source.contains("zone_store") {
            naming += 1;
        }
        bad.extend(faults(shown, source, &mut used));
    }
    assert!(
        naming > 20,
        "{naming} files name the crate, so the scan is wrong"
    );
    assert!(
        bad.is_empty(),
        "a file names the zone files in a way the rule of the state root does not let it:\n{}",
        bad.join("\n")
    );
    let mut idle = Vec::new();
    for (index, (module, item, places)) in WRITES.iter().enumerate() {
        for (place, (path, reason)) in places.iter().enumerate() {
            if !used.contains(&(index, place)) {
                idle.push(format!("`{path}` names `{module}::{item}` ({reason})"));
            }
        }
    }
    assert!(
        idle.is_empty(),
        "WRITES lets a place name a write, and no file there does:\n{}",
        idle.join("\n")
    );
}

/// The manifests of the crates, which only `TAKERS` may use to take the crate.
#[test]
fn only_the_listed_crates_take_zone_store() {
    let mut taken = BTreeSet::new();
    let mut bad = Vec::new();
    let mut directories: Vec<String> = fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|entry| format!("crates/{}", entry.unwrap().file_name().to_string_lossy()))
        .collect();
    directories.push("tadoru".to_owned());
    directories.push("xtask".to_owned());
    for directory in directories {
        for place in [directory.clone(), format!("{directory}/fuzz")] {
            let Ok(text) = fs::read_to_string(root().join(&place).join("Cargo.toml")) else {
                continue;
            };
            let found = manifest_faults(&place, &text);
            if text.contains("zone-store") {
                taken.insert(place);
            }
            bad.extend(found);
        }
    }
    assert!(
        bad.is_empty(),
        "a manifest takes zone-store, which the rule of the state root does not let it:\n{}",
        bad.join("\n")
    );
    for taker in TAKERS {
        assert!(
            taken.contains(taker),
            "{taker} no longer takes zone-store, so TAKERS lists a crate that does not need it: \
             {taken:?}"
        );
    }
}

/// Source that breaks the rule fails, each fixture for its own reason. The paths of the fixtures
/// are in a crate outside the owners and the places of `WRITES`. Breaks: the allow-list of the
/// journal read as a deny-list; a brace group read as one name; the text of a comment or a string
/// read as code; a module named alone; a glob; the rename of the crate.
#[test]
fn a_source_that_breaks_the_rule_fails() {
    let place = "crates/state/src/thing.rs";
    let fixtures: [(&str, &str, &str); 14] = [
        (
            "a write of the journal",
            "fn f() { zone_store::journal::Journal::create(); }",
            "not a read",
        ),
        (
            "a write of the journal in a group",
            "use zone_store::journal::{FILE, Journal};",
            "not a read",
        ),
        (
            "a write of the journal in nested groups",
            "use zone_store::{journal::{self, frozen_zones}, zones};",
            "alone",
        ),
        (
            "a prune of the journal",
            "use zone_store::journal::prune::plan;",
            "not a read",
        ),
        (
            "a copy of a journal",
            "use zone_store::journal::copy::copy_new;",
            "not a read",
        ),
        (
            "a write of the stub file",
            "fn f() { zone_store::learned_stubs::write(a, b, c); }",
            "names the write `write`",
        ),
        (
            "a clear of the stub files",
            "use zone_store::learned_stubs::{path, remove_all_but};",
            "names the write `remove_all_but`",
        ),
        (
            "a write of the clock file",
            "fn f() { zone_store::zone_clock::write(a, b); }",
            "names the write `write`",
        ),
        (
            "a resume of a stopped clock",
            "use zone_store::zone_clock::{Reading, resume_stopped};",
            "names the write `resume_stopped`",
        ),
        (
            "a module alone",
            "use zone_store::learned_stubs;\nfn f() { learned_stubs::write(); }",
            "alone",
        ),
        (
            "a module alone in a group",
            "use zone_store::{zones, zone_clock};",
            "alone",
        ),
        ("a glob", "use zone_store::zone_clock::*;", "glob"),
        (
            "a rename of the crate",
            "use zone_store as store;\nfn f() { store::journal::Journal::create(); }",
            "another name",
        ),
        (
            "a module that no rule covers",
            "use zone_store::chain::Thing;",
            "no rule covers",
        ),
    ];
    for (what, source, why) in fixtures {
        let found = faults(place, source, &mut BTreeSet::new());
        assert!(
            found.iter().any(|fault| fault.contains(why)),
            "{what} must fail with `{why}`: {found:?}"
        );
    }
}

/// Source that keeps the rule passes, so the fixtures above do not fail for a wrong reason, and
/// a name that only looks like the crate is not read as it. Breaks: a path in a comment, a string,
/// a raw string, a doc line or a block comment read as code.
#[test]
fn a_source_that_keeps_the_rule_passes() {
    let place = "crates/state/src/thing.rs";
    let kept = [
        "use zone_store::journal::{FILE, FrozenJournal, frozen_zones};",
        "fn f() { zone_store::learned_stubs::read(a, b); zone_store::learned_stubs::path(a, b); }",
        "use zone_store::zone_clock::{ClockSnapshot, Reading, SharedClock, read};",
        "fn f() { let p = zone_store::zones::DIR; zone_store::telemetry::ZONE_CLOCK_HELD; }",
        "// zone_store::journal::Journal::create() is for config\nfn f() {}",
        "/// zone_store::learned_stubs::write\nfn f() {}",
        "/* zone_store::zone_clock::write /* nested */ zone_store::zone_clock::write */ fn f() {}",
        "const A: &str = \"zone_store::journal::Journal::create \\\" zone_store::zone_clock::write\";",
        "const A: &str = r#\"zone_store::journal::Journal\"#; fn f<'a>(x: &'a str) -> char { '\\'' }",
        "use zone::journal::Journal; use config::zone_store::journal::Journal as Other;",
        "fn my_zone_store() { let zone_stored = 1; }",
    ];
    for source in kept {
        let found = faults(place, source, &mut BTreeSet::new());
        assert!(found.is_empty(), "{source}: {found:?}");
    }
}

/// A place of `WRITES` lets a file name a write, and only that file and the write: another write
/// of the same module fails there, and the same write in another crate fails. Breaks: a place
/// matched as a part of a path in place of its start; a write matched by another write.
#[test]
fn a_place_of_the_list_lets_only_its_own_write() {
    let source = "use zone_store::learned_stubs::write;";
    assert!(faults("crates/tasks/src/learned.rs", source, &mut BTreeSet::new()).is_empty());
    assert!(!faults("crates/api/src/learned.rs", source, &mut BTreeSet::new()).is_empty());
    assert!(!faults("tadoru/src/main2.rs", source, &mut BTreeSet::new()).is_empty());
    let clear = "use zone_store::learned_stubs::remove_all_but;";
    assert!(!faults("tadoru/src/main.rs", clear, &mut BTreeSet::new()).is_empty());
    let clock = "use zone_store::zone_clock::resume_stopped;";
    assert!(faults("tadoru/src/cli.rs", clock, &mut BTreeSet::new()).is_empty());
    assert!(
        !faults(
            "crates/api/src/zone_clock_resume.rs",
            clock,
            &mut BTreeSet::new()
        )
        .is_empty()
    );
    assert!(
        faults(
            "crates/config/src/command/thaw.rs",
            "use zone_store::journal::Journal;",
            &mut BTreeSet::new()
        )
        .is_empty()
    );
    assert!(
        faults(
            "crates/zone-store/src/journal.rs",
            "use zone_store::journal::Journal;",
            &mut BTreeSet::new()
        )
        .is_empty()
    );
}

/// A manifest that takes the crate in a way the rule does not let fails: a crate that is not in
/// `TAKERS`, in each table and under `[target.*]`, under another name, with a path. A taker, and a
/// crate that takes another one, pass.
#[test]
fn a_manifest_that_breaks_the_rule_fails() {
    let broken = [
        (
            "crates/state",
            "[dependencies]\nzone-store.workspace = true\n",
        ),
        (
            "crates/pipeline",
            "[dev-dependencies]\nzone-store = { path = \"../zone-store\" }\n",
        ),
        (
            "crates/cache",
            "[build-dependencies]\nzone-store.workspace = true\n",
        ),
        (
            "crates/acme",
            "[target.'cfg(unix)'.dependencies]\nzone-store.workspace = true\n",
        ),
        (
            "crates/api",
            "[dependencies]\nstore = { package = \"zone-store\", path = \"../zone-store\" }\n",
        ),
        (
            "crates/tasks",
            "[dev-dependencies]\nstore = { workspace = true, package = \"zone-store\" }\n",
        ),
        (
            "crates/blocklist/fuzz",
            "[dependencies]\nzone-store.workspace = true\n",
        ),
    ];
    for (directory, text) in broken {
        assert!(
            !manifest_faults(directory, text).is_empty(),
            "{directory} must fail: {text}"
        );
    }
    let kept = [
        (
            "crates/api",
            "[dependencies]\nzone-store.workspace = true\n",
        ),
        (
            "tadoru",
            "[dev-dependencies]\nzone-store = { workspace = true, features = [\"test-support\"] }\n",
        ),
        (
            "crates/api/fuzz",
            "[dependencies]\nzone-store.workspace = true\n",
        ),
        ("crates/state", "[dependencies]\nconfig.workspace = true\n"),
    ];
    for (directory, text) in kept {
        let found = manifest_faults(directory, text);
        assert!(found.is_empty(), "{directory}: {found:?}");
    }
}
