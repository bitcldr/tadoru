//! Which crate can name each write of the files of the zones.
//!
//! `zone-store` holds the journal of each zone, `stub.zone`, `aging.clock`, and the copy of a
//! secondary with its check, `secondary.zone` and `secondary.checked`, and the rule of the state
//! root says who calls its writes. `config` calls every write of a journal, under its gate or
//! with the server stopped. Outside `config` and `zone-store` a file can name only the listed reads
//! of the journal, and the one hook that fails the next new journal, in the listed tests. The refresh task of `tasks` writes `stub.zone`, and the zone clock writes
//! `aging.clock`, which the binary also resumes with the server stopped. The refresh task of a
//! secondary stages the temporary file of a copy and deletes the files of a zone that stops being a
//! secondary. The load and the check of a copy in `config` write `secondary.checked` under the lock
//! of the applier, and rename the staged copy into place through the value that the stage gave,
//! which no name marks. The start of `config` moves a copy that does not read aside, deletes the
//! temporary files that a crash left, and deletes the files of the zones that are no longer
//! secondaries.
//!
//! The test reads every Rust file of `crates/`, `tadoru/` and `xtask/`, with its comments and the
//! text of its strings blanked, and expands each path that starts at `zone_store`, with its braces.
//! A path fails where:
//!
//! - it is in a file outside `crates/config/` and `crates/zone-store/`, and it names a part of the
//!   journal that `JOURNAL_READS` does not list;
//! - it names a write of `stub.zone`, of `aging.clock`, of `secondary.zone` or of
//!   `secondary.checked` in a file that no entry of `WRITES` lets;
//! - it names a module of the crate alone, a glob, the crate alone, or the crate under another name
//!   (`zone_store as`), because each lets a later line name a write that the scan cannot see;
//! - it names a module of the crate that no rule covers;
//! - it is a `pub use` or a `pub type` of an item of the crate, which puts the item at a public path
//!   that no `zone_store` token marks, unless `PUB_USES` lists it with a reason;
//! - it is in `config` and names `journal`, `zone_clock`, `learned_stubs` or `secondary_copies`
//!   through `crate::`,
//!   `super::`, `self::` or at the start of a path, which would be an alias of the crate.
//!
//! A private `use` of a write stays visible to the child modules of its file, so a place of `WRITES` is a
//! file or a directory of files that may all name it.
//!
//! The manifests are read too: only `config`, `api`, `tasks` and the binary take the crate, and none
//! takes it under another name. Each entry of `WRITES` must be named by a file that it lets, so the
//! list does not outlive a caller, and so must each entry of `PUB_USES`. The scan reads names. A write
//! that goes through a method of a value that a function returned has no name to find, so the
//! clock that a route resumes is held by the capability that the binary hands over, and the names
//! that build a clock are in `WRITES`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The trees whose crates the scan reads, below the root of the repository.
const TREES: [&str; 3] = ["crates", "tadoru", "xtask"];

/// The crate itself, whose files may name anything.
const OWNER: &str = "crates/zone-store/";

/// The crate that calls the writes of a journal, whose files may name any item of `journal`. The
/// writes of the other two files and each `pub use` of it are held like those of any other crate.
const CONFIG: &str = "crates/config/";

/// The crates that take `zone-store` in a manifest, as the directory of each.
const TAKERS: [&str; 4] = ["crates/config", "crates/api", "crates/tasks", "tadoru"];

/// The items of `zone_store::journal` that a file outside `config` and `zone-store` can name: the name of the
/// file, and the reads of the zones that a restore froze. Each is a read.
const JOURNAL_READS: [&str; 4] = ["FILE", "frozen_zones", "FrozenJournal", "FrozenAtRestore"];

/// A `pub use` or a `pub type` of an item of the crate, outside the crate: the file, the path as
/// the scan reads it, and why a public path stays. A
/// public re-export puts the item at a path that a caller names and that the scan cannot see.
const PUB_USES: &[(&str, &str, &str)] = &[
    (
        "crates/config/src/generation.rs",
        "zone_store::journal::JournalMark",
        "a type of the public manifest of a generation, which `config` builds and shows",
    ),
    (
        "crates/config/src/generation.rs",
        "zone_store::journal::ZoneMarks",
        "a type of the public manifest of a generation, which `config` builds and shows",
    ),
    (
        "crates/config/src/command/zone_files/checkpoint.rs",
        "zone_store::journal::prune::CHECKPOINT_BYTES",
        "a bound of the checkpoint command, shown next to its retry bounds, which stay in `config`",
    ),
    (
        "crates/config/src/command/zone_files/checkpoint.rs",
        "zone_store::journal::prune::CHECKPOINT_TRANSACTIONS",
        "a bound of the checkpoint command, shown next to its retry bounds, which stay in `config`",
    ),
    (
        "crates/config/src/command/zone_files/checkpoint.rs",
        "zone_store::journal::prune::CHECKPOINT_WAIT_SECONDS",
        "a bound of the checkpoint command, shown next to its retry bounds, which stay in `config`",
    ),
];

/// The modules and the items of the crate with nothing to write, which any file can name: the two
/// modes of a file, the folder of the zones, and the names of the metrics.
const FREE: [&str; 4] = ["CONFIG_FILE_MODE", "DIRECTORY_MODE", "zones", "telemetry"];

/// A write of `stub.zone`, of `aging.clock`, of `secondary.zone` or of `secondary.checked`: the
/// module, the item, and each place that may name it as the start of a path of a file, with its
/// reason. The path of a place ends with a directory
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
        "journal",
        "fail_next_new_journal_for_tests",
        &[
            (
                "crates/tasks/src/expiry_sweep/tests/",
                "a hook in the tests of the expiry sweep: the next new journal fails",
            ),
            (
                "tadoru/src/cli/tests/zone.rs",
                "a hook in a test of the command line: the next new journal fails",
            ),
        ],
    ),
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
                "tadoru/src/tests.rs",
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
        "secondary_copies",
        "stage",
        &[
            (
                "crates/tasks/",
                "the refresh task of a secondary, which writes the temporary file of a copy outside \
                 the lock of the applier",
            ),
            (
                "crates/config/src/command/witness/tests/copies.rs",
                "a fixture: the temporary file of a copy that a load takes, as the refresh task stages it",
            ),
        ],
    ),
    (
        "secondary_copies",
        "write_checked",
        &[
            (
                "crates/config/src/command/copies.rs",
                "the load of a copy under the lock of the applier, which writes its check",
            ),
            (
                "crates/config/src/command/copies/check.rs",
                "a check of a copy that worked, under the lock of the applier",
            ),
        ],
    ),
    (
        "secondary_copies",
        "set_aside",
        &[
            (
                "crates/config/src/command/witness/tests/copies.rs",
                "a fixture: a copy moved aside to `secondary.zone.damaged`, as a start moves it",
            ),
            (
                "crates/config/src/command/copies/start.rs",
                "the start of `config`, which moves a copy that does not read to \
                 `secondary.zone.damaged`",
            ),
        ],
    ),
    (
        "secondary_copies",
        "remove",
        &[
            (
                "crates/config/src/command/copies/removal.rs",
                "the deletion of the files of a zone that stops being a secondary, under the lock \
                 of the applier, which the refresh task asks for",
            ),
            (
                "crates/config/src/command/witness/tests/copies.rs",
                "a fixture: the files of a copy deleted, as a restore deletes them",
            ),
        ],
    ),
    (
        "secondary_copies",
        "remove_strays",
        &[(
            "crates/config/src/command/copies/start.rs",
            "the start of `config`, which deletes the temporary files that a crash left",
        )],
    ),
    (
        "secondary_copies",
        "remove_all_but",
        &[(
            "crates/config/src/command/copies/start.rs",
            "the start of `config`, which deletes the files of each zone that is not a secondary of \
             the revision",
        )],
    ),
    (
        "zone_clock",
        "resume_stopped",
        &[
            (
                "tadoru/src/cli/zone.rs",
                "`resume` of the command line, with the server stopped",
            ),
            (
                "tadoru/src/cli/tests/restore_notes.rs",
                "a fixture of the restore tests: a clock resumed with the server stopped",
            ),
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
                "crates/config/src/command/witness/tests/sweeps.rs",
                "a fixture: a held clock for the tests of the expiry sweep of the applier",
            ),
            (
                "crates/config/tests/expiry_sweep.rs",
                "a fixture: a held clock for the outcome of the expiry sweep",
            ),
            (
                "crates/api/src/zone_clock_resume/tests.rs",
                "a fixture: a held clock for the route that resumes it",
            ),
            (
                "tadoru/src/cli/tests/restore_notes.rs",
                "a fixture: a clock for the tests of a restore",
            ),
        ],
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
        } else if c == 'r' && matches!(next, Some('"' | '#')) && starts_a_raw_string(&chars, at) {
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

/// Whether the `r` at `at` opens a raw string: no identifier character before it, or a lone `b` or
/// `c` before it, as in `br"..."` and `cr#"..."#`.
fn starts_a_raw_string(chars: &[char], at: usize) -> bool {
    if !prev_is_ident(chars, at) {
        return true;
    }
    matches!(chars[at - 1], 'b' | 'c') && !prev_is_ident(chars, at - 1)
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

/// The tokens of `code`: identifiers, and the marks `:` `{` `}` `,` `*` `=` and `;`. Other
/// characters split words and show as a `~`, which no path crosses. A raw identifier, `r#name`,
/// reads as `name`.
fn tokens(code: &str) -> Vec<Token> {
    let mut found = Vec::new();
    let mut word = String::new();
    let flush = |word: &mut String, found: &mut Vec<Token>| {
        if !word.is_empty() {
            found.push(Token::Word(std::mem::take(word)));
        }
    };
    let chars: Vec<char> = code.chars().collect();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        if c.is_alphanumeric() || c == '_' {
            let raw = word.is_empty()
                && c == 'r'
                && chars.get(at) == Some(&'#')
                && chars
                    .get(at + 1)
                    .is_some_and(|next| next.is_alphabetic() || *next == '_');
            if raw {
                at += 1;
            } else {
                word.push(c);
            }
            continue;
        }
        flush(&mut word, &mut found);
        if c == '\''
            && chars
                .get(at)
                .is_some_and(|next| next.is_alphabetic() || *next == '_')
        {
            // A lifetime, `'a`, is one mark and no name.
            while chars
                .get(at)
                .is_some_and(|next| next.is_alphanumeric() || *next == '_')
            {
                at += 1;
            }
            found.push(Token::Mark('~'));
            continue;
        }
        // A `:` after a gap that follows a `:` starts a new path (`name: ::std::path::Path`), so a
        // separator keeps the two from reading as one `::`.
        if c == ':'
            && found.last() == Some(&Token::Mark(':'))
            && chars
                .get(at.wrapping_sub(2))
                .is_some_and(|before| before.is_whitespace())
        {
            found.push(Token::Mark('~'));
        }
        match c {
            ':' | '{' | '}' | ',' | '*' | '=' | ';' => found.push(Token::Mark(c)),
            c if c.is_whitespace() => {}
            _ => found.push(Token::Mark('~')),
        }
    }
    flush(&mut word, &mut found);
    found
}

/// The keywords of Rust that no path segment can be, so a `::` after one starts a path at the crate
/// root of the edition. `crate`, `self` and `super` are segments and are not here.
const KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "do", "dyn",
    "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl", "in", "let",
    "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref", "return",
    "static", "struct", "trait", "true", "try", "type", "typeof", "unsafe", "unsized", "use",
    "virtual", "where", "while", "yield",
];

/// What a use of the crate names, as paths below `zone_store`: a path of no segment is the crate
/// alone, a last segment `*` is a glob, and `as` after the crate is its rename (`"as"`).
fn named(code: &str) -> Vec<Vec<String>> {
    named_in(&tokens(code))
}

/// What the tokens name below `zone_store`, as [`named`] reads them.
fn named_in(tokens: &[Token]) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if *token != Token::Word("zone_store".to_owned()) {
            continue;
        }
        // `a::zone_store` is a path of another crate or a module of this one. A leading `::` is
        // the crate itself: it follows no name, or a keyword such as `use` or `pub`.
        let after_a_name = at >= 3
            && tokens[at - 1] == Token::Mark(':')
            && tokens[at - 2] == Token::Mark(':')
            && matches!(&tokens[at - 3], Token::Word(before) if !KEYWORDS.contains(&before.as_str()));
        if after_a_name {
            continue;
        }
        match tokens.get(at + 1) {
            Some(Token::Word(word)) if word == "as" => found.push(vec!["as".to_owned()]),
            Some(Token::Mark(':')) if tokens.get(at + 2) == Some(&Token::Mark(':')) => {
                // A path cut right after `zone_store::`, as `zone_store::$module::write` in a macro,
                // names the crate and no more.
                let (paths, _) = tree(tokens, at + 3, &[]);
                if paths.is_empty() {
                    found.push(Vec::new());
                }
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
                // What follows the `::` may be no name, as `::<T>` or a `$item` of a macro. The
                // path so far still counts.
                let (below, end) = tree(tokens, at + 2, &path);
                return if below.is_empty() {
                    (vec![path], end)
                } else {
                    (below, end)
                };
            }
            if tokens.get(at) == Some(&Token::Word("as".to_owned())) {
                at += 2;
            }
            (vec![path], at)
        }
        _ => (Vec::new(), at + 1),
    }
}

/// Whether `shown` is in the crate itself, which may name anything.
fn owned(shown: &str) -> bool {
    shown.starts_with(OWNER)
}

/// What each `pub use` and each `pub type` of `code` makes public, as paths from its start: a
/// `pub use` gives the paths of its tree (a leading `::` is skipped), and a `pub type` gives the
/// paths below `zone_store` in what it aliases. A `pub(crate) use` has a bracket after `pub` and
/// is neither. The first element says which of the two it is.
fn publics(code: &str) -> Vec<(&'static str, Vec<String>)> {
    let tokens = tokens(code);
    let mut found = Vec::new();
    let word = |at: usize, text: &str| tokens.get(at) == Some(&Token::Word(text.to_owned()));
    for at in 0..tokens.len() {
        if !word(at, "pub") {
            continue;
        }
        // `pub(crate) use`, `pub(super) use` and `pub(in path) use`: a path that other files of the
        // crate name. The bracket is a `~` mark on each side.
        let restricted = tokens.get(at + 1) == Some(&Token::Mark('~'))
            && tokens[at + 2..]
                .iter()
                .position(|token| *token == Token::Mark('~'))
                .filter(|close| *close < 12)
                .is_some_and(|close| word(at + 3 + close, "use"));
        if restricted {
            let close = tokens[at + 2..]
                .iter()
                .position(|token| *token == Token::Mark('~'))
                .unwrap_or(0);
            let mut start = at + 4 + close;
            if tokens.get(start) == Some(&Token::Mark(':'))
                && tokens.get(start + 1) == Some(&Token::Mark(':'))
            {
                start += 2;
            }
            found.extend(
                tree(&tokens, start, &[])
                    .0
                    .into_iter()
                    .map(|path| ("restricted", path)),
            );
        } else if word(at + 1, "use") {
            let mut start = at + 2;
            if tokens.get(start) == Some(&Token::Mark(':'))
                && tokens.get(start + 1) == Some(&Token::Mark(':'))
            {
                start += 2;
            }
            found.extend(
                tree(&tokens, start, &[])
                    .0
                    .into_iter()
                    .map(|path| ("use", path)),
            );
        } else if word(at + 1, "type") {
            let rest = &tokens[(at + 2).min(tokens.len())..];
            let Some(equals) = rest.iter().position(|token| *token == Token::Mark('=')) else {
                continue;
            };
            let after = &rest[equals + 1..];
            let end = after
                .iter()
                .position(|token| *token == Token::Mark(';'))
                .unwrap_or(after.len());
            found.extend(
                named_in(&after[..end])
                    .into_iter()
                    .map(|path| ("type", path)),
            );
        }
    }
    found
}

/// The module names of `zone-store` that `config` once held as aliases, and that no path of it
/// may start with now.
const MODULES: [&str; 4] = ["journal", "zone_clock", "learned_stubs", "secondary_copies"];

/// Whether the group that holds the token at `at` has `crate`, `super` or `self` as its root, or has
/// no root, as a block or `use {..}` does. A group of another root, as `zone::{journal::Header}`,
/// names a module of that root.
fn group_root_is_own(tokens: &[Token], at: usize) -> bool {
    let mut depth = 0_usize;
    let mut index = at;
    while index > 0 {
        index -= 1;
        match &tokens[index] {
            Token::Mark('}') => depth += 1,
            Token::Mark('{') if depth == 0 => {
                let rooted = index >= 3
                    && tokens[index - 1] == Token::Mark(':')
                    && tokens[index - 2] == Token::Mark(':');
                return match (rooted, &tokens[index.saturating_sub(3)]) {
                    (true, Token::Word(root)) => {
                        ["crate", "super", "self"].contains(&root.as_str())
                    }
                    _ => true,
                };
            }
            Token::Mark('{') => depth -= 1,
            _ => {}
        }
    }
    true
}

/// The places in `code` where a module of `zone-store` is named without `zone_store`: through
/// `crate::`, `super::` or `self::`, or at the start of a path. Only `config` is read this way.
fn aliases(code: &str) -> Vec<String> {
    let tokens = tokens(code);
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let Token::Word(name) = token else { continue };
        let followed = tokens.get(at + 1) == Some(&Token::Mark(':'))
            && tokens.get(at + 2) == Some(&Token::Mark(':'));
        if !MODULES.contains(&name.as_str()) || !followed {
            continue;
        }
        let before = |back: usize| at.checked_sub(back).map(|index| &tokens[index]);
        let after_colons =
            before(1) == Some(&Token::Mark(':')) && before(2) == Some(&Token::Mark(':'));
        let in_group = matches!(before(1), Some(Token::Mark('{' | ',')));
        let own = if after_colons {
            matches!(before(3), Some(Token::Word(root))
                if ["crate", "super", "self"].contains(&root.as_str()))
        } else if in_group {
            // The name opens a path inside a group: the root of the group says whose it is, and a
            // group that opens a path of its own (`use {..}`, a block) has no root.
            group_root_is_own(&tokens, at)
        } else {
            true
        };
        if own {
            found.push(name.clone());
        }
    }
    found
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
    let code = code(source);
    let in_config = shown.starts_with(CONFIG);
    if in_config {
        for name in aliases(&code) {
            bad.push(format!(
                "{shown}: names the module `{name}` of zone-store without `zone_store`, an alias \
                 that the scan cannot follow. Name `zone_store::{name}` in full"
            ));
        }
    }
    for (kind, path) in publics(&code) {
        // A `pub use` shows its whole path, and a `pub type` the path below `zone_store`.
        let text = match (kind, path.split_first()) {
            ("use", Some((first, rest))) if first == "zone_store" => {
                format!("zone_store::{}", rest.join("::"))
            }
            ("type", _) => format!("zone_store::{}", path.join("::")),
            ("restricted", Some((first, rest))) if first == "zone_store" => {
                // A write at a path of the crate that its other files name unseen. A read, a
                // value or a module of `config` at such a path is not a re-export of a write.
                let write = !writes_named(rest).is_empty()
                    || (!in_config
                        && rest.first().is_some_and(|module| module == "journal")
                        && rest
                            .get(1)
                            .is_some_and(|item| !JOURNAL_READS.contains(&item.as_str())));
                if write {
                    bad.push(format!(
                        "{shown}: `pub(..) use` of `zone_store::{}` puts a write at a path that \
                         the other files of the crate name, which the scan cannot see",
                        rest.join("::")
                    ));
                }
                continue;
            }
            _ => continue,
        };
        match PUB_USES
            .iter()
            .position(|(file, held, _)| *file == shown && *held == text)
        {
            Some(index) => {
                used.insert((usize::MAX, index));
            }
            None => bad.push(format!(
                "{shown}: `pub {kind}` of `{text}` puts an item of zone-store at a public path of \
                 this crate. Name `zone_store` where it is used, or list it in PUB_USES with a reason"
            )),
        }
    }
    for path in named(&code) {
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
            [.., last] if last == "*" => {
                bad.push(format!("{shown}: names a glob, `zone_store::{text}`"));
            }
            [module] => bad.push(format!(
                "{shown}: names the module `{module}` alone, so a later line can name a write the \
                 scan cannot see. Name the item in full"
            )),
            [module, ..] if module == "journal" && in_config => {}
            [module, item, ..] if module == "journal" && JOURNAL_READS.contains(&item.as_str()) => {
            }
            [module, ..]
                if module == "journal"
                    || module == "learned_stubs"
                    || module == "zone_clock"
                    || module == "secondary_copies" =>
            {
                let named = writes_named(&path);
                if named.is_empty() && module == "journal" {
                    bad.push(format!(
                        "{shown}: `zone_store::{text}` is not a read of the journal that \
                         JOURNAL_READS lists, and only `config` calls the writes of a journal"
                    ));
                }
                for index in named {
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

/// The keys of the dependencies in `manifest` that take `zone-store`, in each table and under each
/// `[target.*]`: a key of that name, or a key whose `package` is that name.
fn takes(manifest: &toml::Table) -> Vec<String> {
    let mut scopes = vec![manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values().filter_map(toml::Value::as_table));
    }
    let mut keys = Vec::new();
    for scope in scopes {
        for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(entries) = scope.get(kind).and_then(toml::Value::as_table) else {
                continue;
            };
            for (key, value) in entries {
                let package = value.get("package").and_then(toml::Value::as_str);
                if key == "zone-store" || package == Some("zone-store") {
                    keys.push(key.clone());
                }
            }
        }
    }
    keys
}

/// The faults of the manifest of `directory` (a path from the root), with text `manifest`: the
/// crate taken by a directory that is not in `TAKERS`, and the crate taken under another name. The
/// second element says whether the manifest takes the crate at all.
fn manifest_faults(directory: &str, manifest: &str) -> (Vec<String>, bool) {
    let table: toml::Table = manifest.parse().expect("a manifest");
    let keys = takes(&table);
    let mut bad = Vec::new();
    for key in &keys {
        if key != "zone-store" {
            bad.push(format!(
                "{directory}: takes zone-store under the name `{key}`"
            ));
        } else if !TAKERS.contains(&directory.trim_end_matches("/fuzz")) {
            bad.push(format!("{directory}: takes zone-store, which it may not"));
        }
    }
    (bad, !keys.is_empty())
}

/// The faults of the root manifest, whose `[workspace.dependencies]` a member inherits from under
/// its own key: an entry that is the crate under another name.
fn workspace_faults(manifest: &str) -> Vec<String> {
    let table: toml::Table = manifest.parse().expect("a manifest");
    let Some(entries) = table
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|(key, value)| {
            key.as_str() != "zone-store"
                && value.get("package").and_then(toml::Value::as_str) == Some("zone-store")
        })
        .map(|(key, _)| format!("the workspace names zone-store under the name `{key}`"))
        .collect()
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
    for (index, (file, path, reason)) in PUB_USES.iter().enumerate() {
        if !used.contains(&(usize::MAX, index)) {
            idle.push(format!("`{file}` has no `pub` of `{path}` ({reason})"));
        }
    }
    assert!(
        idle.is_empty(),
        "WRITES or PUB_USES lets a place name an item, and no file there does:\n{}",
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
            let (found, takes) = manifest_faults(&place, &text);
            if takes {
                taken.insert(place);
            }
            bad.extend(found);
        }
    }
    let text = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    bad.extend(workspace_faults(&text));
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
    let fixtures: [(&str, &str, &str); 30] = [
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
            "the module alone in nested groups",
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
            "a write after a byte raw string with an inner quote",
            "const A: &[u8] = br#\"{\"a\":\"b\\\"c\"}\"#; fn f() { zone_store::journal::Journal::create(); }",
            "not a read",
        ),
        (
            "a write after a C raw string with an inner quote",
            "const A: &CStr = cr#\"{\"a\":\"b\\\"c\"}\"#; fn f() { zone_store::journal::Journal::create(); }",
            "not a read",
        ),
        (
            "a write with a turbofish on the type",
            "fn f() { zone_store::journal::Journal::<>::create(); }",
            "not a read",
        ),
        (
            "a write with a turbofish on the function",
            "fn f() { zone_store::learned_stubs::write::<>(a, b, c); }",
            "names the write `write`",
        ),
        (
            "an item that a macro metavariable names",
            "macro_rules! m { ($item:ident) => { zone_store::journal::$item() }; }",
            "alone",
        ),
        (
            "a write through a leading path",
            "use ::zone_store::journal::Journal;",
            "not a read",
        ),
        (
            "a write after while",
            "fn f() { while ::zone_store::journal::Journal::create() {} }",
            "not a read",
        ),
        (
            "a write after dyn",
            "fn f(x: Box<dyn ::zone_store::journal::Journal>) {}",
            "not a read",
        ),
        (
            "a write after where",
            "fn f<T>() where T: ::zone_store::journal::Journal {}",
            "not a read",
        ),
        (
            "a rename through a leading path",
            "use ::zone_store as zs;",
            "another name",
        ),
        (
            "a module that no rule covers",
            "use zone_store::chain::Thing;",
            "no rule covers",
        ),
        (
            "a stage of a copy",
            "fn f() { zone_store::secondary_copies::stage(a, b, c, d, e, f); }",
            "names the write `stage`",
        ),
        (
            "a write of a check of a copy in a group",
            "use zone_store::secondary_copies::{Checked, write_checked};",
            "names the write `write_checked`",
        ),
        (
            "a clear of the copies of the zones gone",
            "use zone_store::secondary_copies::{path, remove_all_but};",
            "names the write `remove_all_but`",
        ),
        (
            "a move aside of a copy",
            "fn f() { zone_store::secondary_copies::set_aside(a, b); }",
            "names the write `set_aside`",
        ),
        (
            "a deletion of the files of a copy",
            "fn f() { zone_store::secondary_copies::remove(a, b); }",
            "names the write `remove`",
        ),
        (
            "a deletion of the temporary files of a copy in a group",
            "use zone_store::secondary_copies::{read, remove_strays};",
            "names the write `remove_strays`",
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
        "use zone_store::secondary_copies::{Checked, PlaceError, Staged, checked_path, path, read};",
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
    let checked = "fn f() { zone_store::secondary_copies::write_checked(a, b, c); }";
    assert!(
        faults(
            "crates/config/src/command/copies.rs",
            checked,
            &mut BTreeSet::new()
        )
        .is_empty()
    );
    let stage = "fn f() { zone_store::secondary_copies::stage(a, b, c, d, e, f); }";
    assert!(
        !faults(
            "crates/config/src/command/copies.rs",
            stage,
            &mut BTreeSet::new()
        )
        .is_empty()
    );
    assert!(
        !faults(
            "crates/tasks/src/secondary.rs",
            checked,
            &mut BTreeSet::new()
        )
        .is_empty()
    );
    let clock = "use zone_store::zone_clock::resume_stopped;";
    assert!(faults("tadoru/src/cli/zone.rs", clock, &mut BTreeSet::new()).is_empty());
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
            "crates/config/src/command/zone_files/thaw.rs",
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
            !manifest_faults(directory, text).0.is_empty(),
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
        let (found, _) = manifest_faults(directory, text);
        assert!(found.is_empty(), "{directory}: {found:?}");
    }
    // A comment that names the crate takes nothing, and a dependency of another name takes nothing.
    let (found, takes) = manifest_faults(
        "crates/state",
        "# the hooks of zone-store\n[dependencies]\nconfig.workspace = true\n",
    );
    assert!(found.is_empty() && !takes, "a comment takes the crate");
}

/// The root manifest that names the crate under another name fails, because a member then takes it
/// as `zs.workspace = true` and the manifest of the member names no `zone-store`. Breaks: the table
/// `[workspace.dependencies]` left unread.
#[test]
fn a_renamed_entry_of_the_workspace_fails() {
    let renamed = "[workspace]\nmembers = []\n\n[workspace.dependencies]\n\
                   zs = { package = \"zone-store\", path = \"crates/zone-store\" }\n";
    assert!(!workspace_faults(renamed).is_empty(), "{renamed}");
    let plain = "[workspace]\nmembers = []\n\n[workspace.dependencies]\n\
                 zone-store = { path = \"crates/zone-store\" }\n";
    assert!(workspace_faults(plain).is_empty(), "{plain}");
}

/// A public path to an item of the crate fails wherever it is, a private use of an item passes, and
/// `config` is held to the writes of the two other files like any crate while it may name its
/// journal. No file of `config` names a module of the crate through `crate::`, `super::` or at the
/// start of a path. Breaks: `pub use` or `pub type` not read; a leading `::` after `pub use` not
/// skipped; a path cut after `zone_store::` read as no path; the alias scan of `config` left out;
/// `config` exempt as a whole; a raw identifier read as three tokens.
#[test]
fn a_public_path_to_the_zone_files_and_a_write_of_config_fail() {
    let lib = "crates/config/src/lib.rs";
    let generation = "crates/config/src/generation.rs";
    let thaw = "crates/config/src/command/zone_files/thaw.rs";
    let refused = [
        (
            lib,
            "pub use zone_store::{journal, learned_stubs, zone_clock};",
            "pub use",
        ),
        (
            "crates/tasks/src/learned.rs",
            "pub use zone_store::learned_stubs::write;",
            "pub use",
        ),
        (
            "crates/api/src/lib.rs",
            "pub use zone_store::zones::DIR;",
            "pub use",
        ),
        (
            generation,
            "pub use ::zone_store::journal::Journal;",
            "pub use",
        ),
        (
            "crates/tasks/src/lib.rs",
            "pub type J = zone_store::journal::Journal;",
            "pub type",
        ),
        (
            "crates/tasks/src/lib.rs",
            "pub type W = fn() -> Option<zone_store::learned_stubs::write>;",
            "pub type",
        ),
        (
            thaw,
            "fn f() { zone_store::learned_stubs::remove_all_but(a, b); }",
            "names the write `remove_all_but`",
        ),
        (
            thaw,
            "fn f() { zone_store::zone_clock::resume_stopped(a, b, c); }",
            "names the write `resume_stopped`",
        ),
        (
            "crates/state/src/x.rs",
            "fn f() { zone_store::learned_stubs::r#write(a, b, c); }",
            "names the write `write`",
        ),
        (
            "crates/api/src/x.rs",
            "macro_rules! m { ($m:ident) => { zone_store::$m::write(); }; }",
            "names the crate alone",
        ),
        (lib, "use zone_store::*;", "glob"),
        (
            "crates/state/src/x.rs",
            "fn f(x: &'a ::zone_store::zone_clock::ZoneClock) {}",
            "names the write `ZoneClock`",
        ),
        (
            "tadoru/src/cli.rs",
            "pub(crate) use zone_store::zone_clock::resume_stopped;",
            "pub(..) use",
        ),
        (
            "tadoru/src/cli.rs",
            "pub(in crate::cli) use ::zone_store::zone_clock::resume_stopped;",
            "pub(..) use",
        ),
        (
            "crates/api/src/x.rs",
            "pub(super) use zone_store::journal::Journal;",
            "pub(..) use",
        ),
        (lib, "use zone_store::learned_stubs;", "alone"),
        (lib, "use zone_store::{journal, zone_clock};", "alone"),
        (
            thaw,
            "use zone_store::zone_clock;\nfn f() { zone_clock::write(a, b); }",
            "alone",
        ),
        // The aliases of `config` that the scan must refuse, in each form.
        (
            generation,
            "use crate::{zone_clock::resume_stopped};",
            "without `zone_store`",
        ),
        (
            generation,
            "use super::zone_clock::write;",
            "without `zone_store`",
        ),
        (
            generation,
            "use self::learned_stubs::remove;",
            "without `zone_store`",
        ),
        (
            lib,
            "fn f() { zone_clock::resume_stopped(a, b, c); }",
            "without `zone_store`",
        ),
        (
            generation,
            "pub use crate::{journal::Journal};",
            "without `zone_store`",
        ),
        (
            generation,
            "pub use super::journal::Journal;",
            "without `zone_store`",
        ),
        (
            lib,
            "pub use journal::fail_next_new_journal_for_tests;",
            "without `zone_store`",
        ),
        (
            thaw,
            "fn f() { crate::journal::Journal::create(); }",
            "without `zone_store`",
        ),
    ];
    for (place, source, why) in refused {
        let found = faults(place, source, &mut BTreeSet::new());
        assert!(
            found.iter().any(|fault| fault.contains(why)),
            "{place}: {source} must fail with `{why}`: {found:?}"
        );
    }
    let kept = [
        (lib, "pub(crate) use zone_store::zones::DIR;"),
        (lib, "use zone_store::{CONFIG_FILE_MODE, DIRECTORY_MODE};"),
        (
            generation,
            "pub use zone_store::journal::{JournalMark, ZoneMarks};",
        ),
        (
            thaw,
            "fn f() { zone_store::journal::Journal::create(); zone_store::journal::Journal::place(); }",
        ),
        (
            thaw,
            "fn f() { command::journal_prune::run(); a::journal::b(); }",
        ),
        (
            thaw,
            "use zone_store::{journal::Journal, zone_clock::Reading};",
        ),
        (thaw, "use zone::{Origin, journal::Header};"),
        (thaw, "fn f(journal: ::std::path::PathBuf) {}"),
        (thaw, "fn f(a: &'a ::std::path::Path) {}"),
        (lib, "pub(crate) use zone_store::zones::DIR;"),
        (
            "crates/tasks/src/learned.rs",
            "use zone_store::learned_stubs::write;",
        ),
    ];
    for (place, source) in kept {
        let mut used = BTreeSet::new();
        let found = faults(place, source, &mut used);
        assert!(found.is_empty(), "{place}: {source}: {found:?}");
    }
}

/// A raw string that a byte or a C prefix opens ends at its own quote, so the text of one holds no
/// code, and the code after it is read. Breaks: the prefix not read, so the string ends at the
/// first inner quote and reads the rest of it as code or hides code.
#[test]
fn a_prefixed_raw_string_is_blanked_whole() {
    let inner = "const A: &[u8] = br#\"zone_store::journal::Journal::create \" quote\"#;";
    assert!(!code(inner).contains("zone_store"), "{}", code(inner));
    let c = "const A: &CStr = cr\"zone_store::journal::Journal::create\";";
    assert!(!code(c).contains("zone_store"), "{}", code(c));
    let after =
        "const A: &[u8] = br#\"a \" b\"#; fn f() { zone_store::journal::Journal::create(); }";
    assert!(
        code(after).contains("zone_store::journal"),
        "{}",
        code(after)
    );
    assert!(faults("crates/state/src/x.rs", c, &mut BTreeSet::new()).is_empty());
}
