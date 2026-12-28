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
//! - it names a write of `stub.zone`, of `aging.clock`, of `secondary.zone`, of
//!   `secondary.checked`, of `signed.zone` or of `signed.next` in a file that no entry of `WRITES`
//!   lets;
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
            (
                "crates/api/src/zone_secondary/tests.rs",
                "a fixture: the temporary file of a copy that a load takes, as the refresh task stages it",
            ),
            (
                "crates/api/src/zone_local_root/tests/harness.rs",
                "a fixture: the temporary file of a copy of the root that a load takes, as the task \
                 of a local root stages it",
            ),
            (
                "crates/config/src/command/witness/tests/root_loads.rs",
                "a fixture: the temporary file of a copy of the root that a load takes, as the task \
                 of a local root stages it",
            ),
            (
                "crates/config/src/command/witness/tests/root_starts.rs",
                "a fixture: the copy of the root that a start finds on the disk, as a load left it",
            ),
            (
                "crates/config/src/command/catalog_sync/fixture.rs",
                "a fixture: the temporary file of a copy that a load takes, and a copy that a run \
                 before left",
            ),
            (
                "crates/config/tests/release_paths.rs",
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
            (
                "crates/config/src/command/copies/root/load.rs",
                "the load and the check of the copy of a local root, under the lock of the applier, \
                 which write its check",
            ),
            (
                "crates/config/src/command/witness/tests/root_starts.rs",
                "a fixture: the check of the copy of the root that a start finds on the disk",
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
            (
                "crates/config/src/command/copies/root/start.rs",
                "the start of a local root and the move aside that its task asks for, which move a \
                 copy of the root to `secondary.zone.damaged`",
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
            (
                "crates/config/src/command/witness/command.rs",
                "a reset of the apex of a secondary, which deletes its copy once its row is gone, \
                 with the server stopped and the lock of the state root held",
            ),
        ],
    ),
    (
        "secondary_copies",
        "remove_for_restore",
        &[(
            "tadoru/src/cli/restore_zones.rs",
            "a restore under its mark, which deletes every copy through the pinned state root",
        )],
    ),
    (
        "secondary_copies",
        "fail_next_restore_delete_at",
        &[
            (
                "tadoru/src/cli/tests/restore_accounts.rs",
                "a hook in a test of the command line: the clean-up of a finished restore fails",
            ),
            (
                "tadoru/src/cli/tests/restore_copies.rs",
                "a hook in a test of the command line: the next delete of the copies by a restore \
                 fails",
            ),
        ],
    ),
    (
        "secondary_copies",
        "remove_strays",
        &[
            (
                "crates/config/src/command/copies/start.rs",
                "the start of `config`, which deletes the temporary files that a crash left",
            ),
            (
                "crates/config/src/command/copies/root/start.rs",
                "the start of a local root, which deletes the temporary files that a crash left",
            ),
        ],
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
            (
                "crates/config/src/command/signing/release/tests.rs",
                "a fixture of the stopped end of a hold: a clock resumed with the server stopped",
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
                "crates/config/tests/release_paths/journal.rs",
                "a fixture: a held clock for the release test of the expiry sweep",
            ),
            (
                "crates/api/src/zone_clock_resume/tests.rs",
                "a fixture: a held clock for the route that resumes it",
            ),
            (
                "tadoru/src/cli/tests/restore_notes.rs",
                "a fixture: a clock for the tests of a restore",
            ),
            (
                "tadoru/tests/whole_server/signing_health.rs",
                "a fixture: a clock in the past, in a directory of its own",
            ),
        ],
    ),
    (
        "signed_zones",
        "prepare",
        &[
            (
                "crates/config/src/command/signing/end/tests.rs",
                "a fixture: the prepared version of a change that a start ends",
            ),
            (
                "crates/config/src/command/signing/renew.rs",
                "a renewal prepares its version before the row names it",
            ),
        ],
    ),
    (
        "signed_zones",
        "settle",
        &[
            (
                "crates/config/src/command/signing/renew.rs",
                "a renewal gives its version its name after the row names it",
            ),
            (
                "crates/config/src/command/signing/start.rs",
                "the start gives a version its name after its row is proven",
            ),
        ],
    ),
    (
        "signed_zones",
        "discard_next",
        &[
            (
                "crates/config/src/command/signing/end.rs",
                "the end of a change of signed zones deletes the version that it prepared",
            ),
            (
                "crates/config/src/command/signing/renew.rs",
                "a renewal deletes a prepared version that the proven row does not name",
            ),
            (
                "crates/config/src/command/signing/start.rs",
                "the start deletes a prepared version that is of no more use",
            ),
        ],
    ),
    (
        "signed_zones",
        "set_aside",
        &[
            (
                "crates/config/src/command/signing/renew.rs",
                "a renewal moves a damaged prepared version aside",
            ),
            (
                "crates/config/src/command/signing/start.rs",
                "the start moves a damaged signed version aside",
            ),
        ],
    ),
    (
        "signed_zones",
        "set_aside_foreign",
        &[], // no crate outside the owners until the signing engine calls it
    ),
    (
        "signed_zones",
        "remove",
        &[(
            "crates/config/src/command/signing/debt.rs",
            "the end of the signing of a zone deletes its signed files, once the zone serves unsigned",
        )],
    ),
    (
        "signed_zones",
        "remove_strays",
        &[(
            "crates/config/src/command/signing/start.rs",
            "the start deletes the temporary files of a zone that it judged",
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
const MODULES: [&str; 5] = [
    "journal",
    "zone_clock",
    "learned_stubs",
    "secondary_copies",
    "signed_zones",
];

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
                    || module == "secondary_copies"
                    || module == "signed_zones" =>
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
    let fixtures: [(&str, &str, &str); 31] = [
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
        (
            "a settle of a signed version",
            "fn f() { zone_store::signed_zones::settle(a, b, c, d); }",
            "names the write `settle`",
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

/// The tests that say that a key of the second factors is durable, so that it can seal, with no file of it.
const DURABLE_IN_TESTS: [&str; 6] = [
    "crates/state/src/auth/second_factor/enroll/tests.rs",
    "crates/state/src/auth/second_factor/tests.rs",
    "crates/api/src/routes/second_factor_tests.rs",
    "crates/api/src/routes/enrollment_tests.rs",
    "crates/state/src/backup/seal_key_tests.rs",
    "tadoru/src/cli/tests/restore_seeds.rs",
];

/// The files outside [`DURABLE_IN_TESTS`] that name `SealingKey::of_durable`, each once for each use. The
/// function itself is no use.
fn durable_keys(files: &[(String, String)]) -> Vec<&str> {
    let word = |text: &str| Token::Word(String::from(text));
    let mut found = Vec::new();
    for (shown, source) in files {
        if DURABLE_IN_TESTS.contains(&shown.as_str()) {
            continue;
        }
        let tokens = tokens(&code(source));
        for (at, token) in tokens.iter().enumerate() {
            let declared = at > 0 && tokens[at - 1] == word("fn");
            if *token == word("of_durable") && !declared {
                found.push(shown.as_str());
            }
        }
    }
    found
}

/// The product calls a key of the second factors durable at one place, in the owner of its file. The compiler cannot
/// hold that duty of the caller. Break: a second call, in a route or in a file that has the word already.
#[test]
fn only_the_owner_of_its_file_calls_a_seal_key_durable() {
    let owner = "crates/front/src/secrets/seal_key.rs";
    let made = "crates/state/src/auth/second_factor.rs";
    let mut files = files(&root());
    assert_eq!(durable_keys(&files), [owner]);
    for test in DURABLE_IN_TESTS {
        assert!(files.iter().any(|(shown, _)| shown == test), "{test}");
    }
    for more in [owner, made, "crates/api/src/routes/login.rs"] {
        let at = files.iter().position(|(shown, _)| shown == more).unwrap();
        let kept = files[at].1.clone();
        files[at]
            .1
            .push_str("fn more(key: Arc<SealKey>) { SealingKey::of_durable(key); }");
        assert_eq!(durable_keys(&files).len(), 2, "{more}");
        files[at].1 = kept;
    }
}

/// The crates whose files name no owner type of a part. `state` holds the owner types, and
/// `sqlite-base` names the parts as values, not the types of `state`.
const PART_OWNERS: [&str; 2] = ["crates/state/", "crates/sqlite-base/"];

/// An owner type of a part, the name of its part (`Part::name`), and each place that may name it
/// as a path of a file, with its reason. The path of a place is a file, or ends with a directory
/// slash, which only the one write path of the configuration uses. A type that a
/// file names can call each write of its part, so the table lists the file, and the review reads
/// the row. A part that has an owner type in `state` adds one row here, and a part whose owner
/// type is in a crate of its own is a row of [`PARTS_OUTSIDE_STATE`].
type PartWrite = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// The parts whose owner type is in a crate of its own, with one holder, and holds no part lock:
/// the name of the part (`Part::name`), the crate, and the path of the owner type in it. No file
/// outside the crate reaches the type: by a path, by a `use` of it, renamed or not, by a glob of
/// its module, or by a path through a name that a `use` gives the module.
const PARTS_OUTSIDE_STATE: [(&str, &str, [&str; 3]); 1] = [(
    "query_log",
    "crates/query-log/",
    ["query_log", "part", "Part"],
)];

/// The paths that a `use` item of `tokens`, from its `use` word at `at`, gives, each with the
/// local name that it binds: the last segment, or the name after `as`, or none for a glob. A
/// leading `::` is skipped.
fn use_bindings(tokens: &[Token], at: usize) -> Vec<(Vec<String>, Option<String>)> {
    fn walk(
        tokens: &[Token],
        mut at: usize,
        prefix: &[String],
        found: &mut Vec<(Vec<String>, Option<String>)>,
    ) -> usize {
        match tokens.get(at) {
            Some(Token::Mark('*')) => {
                let mut path = prefix.to_vec();
                path.push("*".to_owned());
                found.push((path, None));
                at + 1
            }
            Some(Token::Mark('{')) => {
                at += 1;
                while at < tokens.len() && tokens[at] != Token::Mark('}') {
                    at = walk(tokens, at, prefix, found).max(at + 1);
                    if tokens.get(at) == Some(&Token::Mark(',')) {
                        at += 1;
                    }
                }
                at + 1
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
                    return walk(tokens, at + 2, &path, found);
                }
                let mut local = path.last().cloned();
                if tokens.get(at) == Some(&Token::Word("as".to_owned())) {
                    if let Some(Token::Word(alias)) = tokens.get(at + 1) {
                        local = Some(alias.clone());
                    }
                    at += 2;
                }
                found.push((path, local));
                at
            }
            _ => at + 1,
        }
    }
    let mut found = Vec::new();
    let mut start = at + 1;
    while tokens.get(start) == Some(&Token::Mark(':')) {
        start += 1;
    }
    walk(tokens, start, &[], &mut found);
    found
}

/// The faults of a file `shown` with `source` that reaches the owner type of a part of
/// [`PARTS_OUTSIDE_STATE`] from outside its crate. A name in a comment or a string is no name.
fn outside_part_faults(shown: &str, source: &str) -> Vec<String> {
    let code = code(source);
    let tokens = tokens(&code);
    let mut bad = Vec::new();
    for (part, home, owner) in PARTS_OUTSIDE_STATE {
        if shown.starts_with(home) {
            continue;
        }
        let [krate, module, item] = owner;
        let shown_owner = owner.join("::");
        let path_at = |at: usize, path: &[&str]| {
            path.iter().enumerate().all(|(n, segment)| {
                tokens.get(at + 3 * n) == Some(&Token::Word((*segment).to_owned()))
                    && (n + 1 == path.len()
                        || (tokens.get(at + 3 * n + 1) == Some(&Token::Mark(':'))
                            && tokens.get(at + 3 * n + 2) == Some(&Token::Mark(':'))))
            })
        };
        // The names that a `use` gives the module of the type, so a path through one reaches it.
        let mut modules = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            if *token == Token::Word("use".to_owned()) {
                for (path, local) in use_bindings(&tokens, at) {
                    let segments: Vec<&str> = path.iter().map(String::as_str).collect();
                    match segments.as_slice() {
                        [k, m, i] if k == &krate && m == &module && i == &item => {
                            bad.push(format!(
                                "{shown}: a `use` of `{shown_owner}`, the owner type of the part \
                             {part}, outside {home}"
                            ))
                        }
                        [k, m, "*"] if k == &krate && m == &module => bad.push(format!(
                            "{shown}: a glob of `{krate}::{module}` reaches `{shown_owner}`, the \
                             owner type of the part {part}, outside {home}"
                        )),
                        [k, "*"] if k == &krate => bad.push(format!(
                            "{shown}: a glob of `{krate}` reaches `{shown_owner}`, the owner type \
                             of the part {part}, outside {home}"
                        )),
                        [k] if k == &krate && local.as_deref() != Some(krate) => {
                            bad.push(format!(
                                "{shown}: renames `{krate}` with `as`, which the scan cannot \
                                 follow to `{shown_owner}`"
                            ));
                        }
                        [k, m] if k == &krate && m == &module => {
                            modules.extend(local);
                        }
                        _ => {}
                    }
                }
            }
            if path_at(at, &owner) {
                bad.push(format!(
                    "{shown}: names `{shown_owner}`, the owner type of the part {part}, outside \
                     {home}"
                ));
            }
        }
        for local in &modules {
            for at in 0..tokens.len() {
                if path_at(at, &[local.as_str(), item]) {
                    bad.push(format!(
                        "{shown}: names `{local}::{item}`, which is `{shown_owner}`, the owner \
                         type of the part {part}, outside {home}"
                    ));
                }
            }
        }
    }
    bad.sort();
    bad.dedup();
    bad
}

/// No file outside the crate of a part of [`PARTS_OUTSIDE_STATE`] reaches its owner type.
#[test]
fn no_file_outside_its_crate_reaches_the_owner_type_of_a_part() {
    let bad: Vec<String> = files(&root())
        .iter()
        .flat_map(|(shown, source)| outside_part_faults(shown, source))
        .collect();
    assert!(
        bad.is_empty(),
        "a file reaches the owner type of a part outside its crate:\n{}",
        bad.join("\n")
    );
}

/// A file outside the crate that reaches the owner type of the part of the query log fails: by a
/// plain path, by a `use` of it renamed with `as`, by a glob of its module, by a glob of the crate,
/// by a rename of the crate, and by a path through a name that a `use` gives the module. A comment
/// or a string with the path passes, and so do the other items of the module and the crate itself.
/// Breaks: a scan of the text `part::Part`; a scan of the full path alone.
#[test]
fn a_file_that_reaches_the_owner_type_of_the_query_log_fails() {
    let file = "crates/state/src/x.rs";
    for (source, reason) in [
        (
            "fn f() { let _ = query_log::part::Part::start; }",
            "names `query_log::part::Part`",
        ),
        (
            "fn f() { let _ = ::query_log::part::Part::start; }",
            "names `query_log::part::Part`",
        ),
        (
            "use query_log::part::Part as P;",
            "a `use` of `query_log::part::Part`",
        ),
        (
            "use query_log::part::{Part, Log};",
            "a `use` of `query_log::part::Part`",
        ),
        ("use query_log::part::*;", "a glob of `query_log::part`"),
        ("use query_log::*;", "a glob of `query_log`"),
        ("use query_log as q;", "renames `query_log` with `as`"),
        (
            "use query_log::part::{self as log_part};\nfn f() { let _ = log_part::Part::start; }",
            "names `log_part::Part`",
        ),
        (
            "use query_log::{part};\nfn f() { let _ = part::Part::start; }",
            "names `part::Part`",
        ),
    ] {
        let found = outside_part_faults(file, source);
        assert!(
            found.iter().any(|line| line.contains(reason)),
            "{source}: {found:?}"
        );
    }
    for source in [
        "// query_log::part::Part and part::Part\nfn f() {}",
        "fn f() { let _ = \"query_log::part::Part\"; }",
        "use query_log::part::{self as log_part, FoundRecord};\nfn f() { log_part::MIGRATIONS; }",
        "fn f() { let _ = ::query_log::part::MIGRATIONS; }",
        "use query_log;\nfn f() { let _ = sqlite_base::part::Part::QueryLog; }",
    ] {
        assert_eq!(
            outside_part_faults(file, source),
            Vec::<String>::new(),
            "{source}"
        );
    }
    assert_eq!(
        outside_part_faults(
            "crates/query-log/src/flow/begin.rs",
            "use crate::part::Part;\nfn f() { query_log::part::Part::start; }"
        ),
        Vec::<String>::new()
    );
}

/// A field outside `state` whose type holds an owner type: the struct, the field, the owner type,
/// its reach, whether the scan follows its name, and why. A field whose name is too common to
/// follow (`store`, `copy`) is listed and not followed: its files are in the one write path of the
/// configuration, which a directory place covers. Such a field lets a file write a part through `.field` and never name the type, so a
/// file that names `.field` needs a place of the owner type, as one that names the type does. A
/// field of this kind that is not here fails the scan.
const CARRIERS: &[(&str, &str, &str, Reach, bool, &str)] = &[
    (
        "ApiState",
        "auth",
        "AuthStore",
        Reach::Public,
        true,
        "the state that the routes share holds the accounts store for the handlers",
    ),
    (
        "OpenedWitness",
        "store",
        "SerialWitness",
        Reach::Public,
        false,
        "the witness that a command of the applier opened, in the one write path",
    ),
    (
        "WitnessRestore",
        "copy",
        "SerialWitness",
        Reach::Public,
        false,
        "the copy of the witness of a restore, in the one write path",
    ),
    (
        "WitnessRestore",
        "ledger",
        "ControlStore",
        Reach::Public,
        false,
        "the ledger that a restore of the witness reads, in the one write path",
    ),
    (
        "ToDrain",
        "store",
        "RecordTimes",
        Reach::Crate,
        false,
        "the times that the journal book drains, in the one write path",
    ),
    (
        "Mode",
        "variant",
        "RecordTimes",
        Reach::Crate,
        false,
        "the mode of the times of records in the one write path",
    ),
    (
        "Held",
        "store",
        "SerialWitness",
        Reach::Children,
        false,
        "the hold of the witness in the one write path",
    ),
    (
        "LandStep",
        "variant",
        "SerialWitness",
        Reach::Crate,
        false,
        "a step of the landing of a settle in the one write path",
    ),
    (
        "ConfigManager",
        "control",
        "ControlStore",
        Reach::Children,
        false,
        "the one writer holds the ledger",
    ),
    (
        "Opened",
        "auth",
        "AuthStore",
        Reach::Children,
        false,
        "what the start opened, for the server",
    ),
    (
        "Parts",
        "auth",
        "AuthStore",
        Reach::Children,
        false,
        "the parts of the server that the start wires",
    ),
    (
        "Reload",
        "auth",
        "AuthStore",
        Reach::Children,
        false,
        "what a reload of the server holds",
    ),
];

/// A `type` alias of an owner type outside `state`: the file, the alias, and why. An alias hides
/// the type from every file that names the alias, so none is free.
const ALIASES: &[(&str, &str, &str)] = &[
    (
        "tadoru/src/accounts.rs",
        "Job",
        "a closure that takes the store, used in the file alone",
    ),
    (
        "crates/api/src/setup.rs",
        "Break",
        "a function pointer inside one test, which takes the store",
    ),
];

/// The owner types of the parts of the one state file, and the files that name each. The scan
/// reads names, and the names of the fields of [`CARRIERS`]: a write through a value that a
/// function gave back has no name to find, so the types that a function gives back are named
/// where the function is.
const PART_WRITES: &[PartWrite] = &[
    (
        "AuthStore",
        "auth",
        &[
            ("crates/api/src/auth.rs", "through ApiState::auth"),
            (
                "crates/api/src/audit.rs",
                "the pages of the audit, inside the reads of the accounts",
            ),
            (
                "crates/api/src/audit/lines.rs",
                "a line of the log for each entry, which reads alone",
            ),
            (
                "crates/api/src/audit/lines/tests.rs",
                "a test that makes an account, through ApiState::auth",
            ),
            (
                "crates/api/src/auth/reads.rs",
                "the reads of the accounts on blocking threads",
            ),
            (
                "crates/api/src/guard/audit_tests.rs",
                "a test that writes a row of the sessions",
            ),
            (
                "crates/api/src/auth/reads/tests.rs",
                "a test that builds the store",
            ),
            (
                "crates/api/src/blocking_refresh.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/dns_client/route/tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/guard/person_tests.rs",
                "through ApiState::auth: a test that makes the accounts and the sessions of its callers",
            ),
            (
                "crates/api/src/guard/rights_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/guard/groups_tests.rs",
                "through ApiState::auth",
            ),
            ("crates/api/src/guard/tests.rs", "through ApiState::auth"),
            (
                "crates/api/src/guard/wiped_tests.rs",
                "through ApiState::auth: a test that makes the account of its caller",
            ),
            (
                "crates/api/src/guard/zone_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/lib.rs",
                "the state that the routes share holds the store",
            ),
            (
                "crates/api/src/list_import/tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/node_secrets/tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/tsig_keys/tests.rs",
                "through ApiState::auth",
            ),
            ("crates/api/src/acts/tests.rs", "through ApiState::auth"),
            (
                "crates/api/src/routes/account_failures_tests.rs",
                "a test that builds the store",
            ),
            (
                "crates/api/src/routes/resting_tokens_tests.rs",
                "a test that makes an account and its link to a provider, through ApiState::auth",
            ),
            (
                "crates/api/src/routes/account_tokens.rs",
                "through ApiState::auth: the token that an administrator makes for an account",
            ),
            (
                "crates/api/src/routes/account_tokens_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/account_groups.rs",
                "through ApiState::auth: the groups of accounts and the rights",
            ),
            (
                "crates/api/src/routes/accounts.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/accounts_tests.rs",
                "a test that builds the store",
            ),
            (
                "crates/api/src/routes/first_admin.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/first_admin_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/health_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/patch_blocking_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/secret_bodies_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/off_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/login.rs",
                "whether the second factor of an account is on, and the new hash of the same password after a good login",
            ),
            (
                "crates/api/src/routes/proof.rs",
                "through ApiState::auth: whether the second factor of an account is on, on the thread of the hash",
            ),
            (
                "crates/api/src/routes/proved_change.rs",
                "through ApiState::auth: the use of the proof of a person for one change of the configuration",
            ),
            (
                "crates/api/src/routes/proved_change_tests.rs",
                "a test that takes a role or a session away between the check of a proof and its use",
            ),
            (
                "crates/api/src/routes/sign_in_groups.rs",
                "through ApiState::auth: the map of the groups of a login provider, with the proof of an administrator",
            ),
            (
                "crates/api/src/routes/sign_in_groups_tests.rs",
                "a test that gives a group another role, and a person a group of a provider",
            ),
            (
                "crates/api/src/routes/sign_in_settings_tests.rs",
                "a test that gives a person each role, and the one of an administrator by a group",
            ),
            (
                "crates/api/src/routes/code.rs",
                "through ApiState::auth: the check of a code, and the audit row of an account with too many wrong ones",
            ),
            (
                "crates/api/src/routes/code_tests.rs",
                "through ApiState::auth: a test that gives an account a second factor and reads what a code wrote",
            ),
            (
                "crates/api/src/routes/second_factor.rs",
                "through ApiState::auth: new recovery codes, and the removal of a second factor",
            ),
            (
                "crates/api/src/routes/factor_routes_tests.rs",
                "through ApiState::auth: a test that gives an account a second factor and reads what the routes wrote",
            ),
            (
                "crates/api/src/routes/enrollment.rs",
                "through ApiState::auth: the seed that waits, the check of its first code and the write that turns it on",
            ),
            (
                "crates/api/src/routes/enrollment_tests.rs",
                "through ApiState::auth: a test that reads what the enrollment wrote",
            ),
            (
                "crates/api/src/routes/factor_rule_tests.rs",
                "through ApiState::auth: a test that gives accounts a group, a token and a second factor, for the rule that asks for one",
            ),
            (
                "crates/api/src/routes/second_factor_tests.rs",
                "through ApiState::auth: a test that gives an account a second factor",
            ),
            (
                "crates/api/src/routes/rehash_tests.rs",
                "through ApiState::auth: a test that gives an account a weaker hash and reads what a login made of it",
            ),
            ("crates/api/src/routes/session.rs", "through ApiState::auth"),
            (
                "crates/api/src/routes/sessions.rs",
                "through ApiState::auth: the list and the end of sessions",
            ),
            (
                "crates/api/src/routes/sessions_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/session_tests.rs",
                "through ApiState::auth",
            ),
            ("crates/api/src/routes/tests.rs", "through ApiState::auth"),
            (
                "crates/api/src/routes/tests/given.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/proof_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/ways_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/target_tests.rs",
                "through ApiState::auth",
            ),
            ("crates/api/src/routes/tokens.rs", "through ApiState::auth"),
            (
                "crates/api/src/routes/tokens_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/routes/write_charge_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/setup.rs",
                "the one-time token that makes the first administrator",
            ),
            (
                "crates/api/src/setup/settle_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/socket_browser_tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/zone_clock_resume/tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/api/src/zone_records/tests/guarded.rs",
                "through ApiState::auth",
            ),
            (
                "crates/front/src/listeners/testing.rs",
                "a fixture of the listeners that builds a store for a login",
            ),
            (
                "crates/front/src/listeners/tests.rs",
                "through ApiState::auth",
            ),
            (
                "crates/front/src/listeners/tests/console_http3/alt_svc.rs",
                "through ApiState::auth",
            ),
            (
                "crates/front/src/secrets/dnssec/tests/route.rs",
                "a test of the routes of the zones that makes an account with the right on one zone",
            ),
            (
                "crates/front/src/secrets/routes/tests.rs",
                "a test of the routes of the secrets that builds a store for a login",
            ),
            (
                "crates/front/src/secrets/tsig/routes/tests.rs",
                "a test of the routes of the TSIG keys that builds a store for a login",
            ),
            (
                "crates/config/src/command/prune/audit_clean.rs",
                "the clean-up of the acts of the sessions, which runs under the lock of the applier",
            ),
            (
                "crates/tasks/src/audit_clean.rs",
                "the task that runs that clean-up",
            ),
            (
                "crates/tasks/src/auth_log.rs",
                "the retry of the cut of the log of the store",
            ),
            (
                "crates/tasks/src/last_use.rs",
                "the hourly write of the last uses",
            ),
            (
                "tadoru/src/accounts.rs",
                "the command `accounts`, which changes an account with the server stopped",
            ),
            ("tadoru/src/accounts_tests.rs", "the tests of that command"),
            (
                "tadoru/src/cli/tests/restore.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_accounts.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_credentials.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_ledger.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_seeds.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_era.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_mac.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_order.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/dns_client_route/tests/route.rs",
                "a test of the route that makes the accounts it needs",
            ),
            (
                "tadoru/src/main.rs",
                "the start opens the store and hands it to the server",
            ),
            ("tadoru/src/tests/held_read.rs", "through ApiState::auth"),
            (
                "tadoru/src/tests/local_root/api_read.rs",
                "a test of the read of the local root through the API, over a store of its own",
            ),
        ],
    ),
    (
        "ControlStore",
        "control",
        &[
            (
                "crates/api/src/acts/tests.rs",
                "a test that makes the ledger refuse the row of an act",
            ),
            (
                "crates/api/src/guard/audit_tests.rs",
                "a test that writes the rows of the overrides that the audit lists",
            ),
            (
                "crates/config/src/lib.rs",
                "the crate re-exports the types of the one write path that carry the ledger",
            ),
            (
                "crates/config/src/command.rs",
                "the one write path of the configuration holds the store",
            ),
            (
                "crates/config/src/command/",
                "the steps of each command that the applier runs, in the one write path of the configuration, and their tests",
            ),
            (
                "crates/front/src/secrets/dnssec/tests/turn_on.rs",
                "a test of the answer for old DS records that writes the ends of a signing",
            ),
            (
                "crates/front/src/secrets/pair/tests.rs",
                "a test of a change of the PKCS #12 file whose save fails the write of activated in the ledger of its state root",
            ),
            (
                "crates/tasks/src/record_prune/tests/rounds.rs",
                "a test of the prune of records that fills a ledger",
            ),
            (
                "crates/zone-store/src/journal/chain.rs",
                "a test of the chain of a journal that reads the journals of a ledger",
            ),
            (
                "tadoru/src/challenges.rs",
                "the end of the restore that holds the challenges to the ledger",
            ),
            (
                "tadoru/src/cli/restore.rs",
                "the restore puts the files of an archive back",
            ),
            (
                "tadoru/src/cli/restore_usable.rs",
                "the restore opens the staged stores to check that the server can run on them",
            ),
            (
                "tadoru/src/cli/restore_witness.rs",
                "the restore reads the ledger and copies the witness of an archive",
            ),
            (
                "tadoru/src/cli/tests/restore.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_era.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_ledger.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_runs.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_stub.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/restore_witness.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/witness_commands.rs",
                "a test of a command of the binary that builds the store",
            ),
            (
                "tadoru/src/cli/tests/zone_signing.rs",
                "a test of the signing of a zone that leaves the staged command of an earlier server",
            ),
            (
                "tadoru/src/main.rs",
                "the start passes the ledger that the step of the state file opened to the manager",
            ),
        ],
    ),
    (
        "RecordTimes",
        "record_times",
        &[(
            "crates/config/src/command/",
            "the steps of the commands that change the times of records, in the one write path of the configuration, and their tests",
        )],
    ),
    (
        "SerialWitness",
        "serials",
        &[
            (
                "crates/config/src/lib.rs",
                "the crate re-exports the types of the one write path that carry the witness",
            ),
            (
                "crates/config/src/command.rs",
                "the one write path of the configuration holds the witness in its carriers",
            ),
            (
                "crates/config/src/command/",
                "the steps of each command that the applier runs, in the one write path of the configuration, and their tests",
            ),
            (
                "crates/config/tests/witness_rules.rs",
                "the test of the rules of the witness through the applier",
            ),
            (
                "tadoru/src/cli/restore.rs",
                "the restore puts the files of an archive back",
            ),
            (
                "tadoru/src/cli/restore_witness.rs",
                "the copy, the dry run and the merge of the witness of a restore",
            ),
            (
                "tadoru/src/cli/tests/restore_serials.rs",
                "a test of a command of the binary that reads the part with no write",
            ),
        ],
    ),
];

/// Whether `place` of `PART_WRITES` lets the file `shown`.
fn place_lets(place: &str, shown: &str) -> bool {
    if place.ends_with('/') {
        shown.starts_with(place)
    } else {
        shown == place
    }
}

/// Mark the place of row `row` of `PART_WRITES` that lets `shown`, or say that none does.
fn let_place(
    shown: &str,
    row: usize,
    what: &str,
    used: &mut BTreeSet<(usize, usize)>,
    bad: &mut Vec<String>,
) {
    match PART_WRITES[row]
        .2
        .iter()
        .position(|(place, _)| place_lets(place, shown))
    {
        Some(place) => {
            used.insert((row, place));
        }
        None => bad.push(format!(
            "{shown}: names {what}, and no place of PART_WRITES for `{}` lets it",
            PART_WRITES[row].0
        )),
    }
}

/// How far a field reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Its own module alone.
    Private,
    /// Private, in a file with child modules (a crate root, a `mod.rs` or a file with `mod x;`):
    /// the files below it reach it too, and no file elsewhere does.
    Children,
    /// `pub(crate)`, `pub(super)` or `pub(in ..)`: the files of its crate.
    Crate,
    /// `pub`: every crate that names the struct.
    Public,
}

/// The reach of the field whose tokens before its colon are `before`.
fn reach_of(before: &[Token]) -> Reach {
    match before
        .iter()
        .position(|token| token == &Token::Word("pub".to_owned()))
    {
        None => Reach::Private,
        Some(at) if before.get(at + 1) == Some(&Token::Mark('~')) => Reach::Crate,
        Some(_) => Reach::Public,
    }
}

/// Each field of each struct of `tokens`, as the name of the struct, the name of the field and the
/// tokens of its type, and how far it reaches. A tuple struct has the field `0` with all its
/// tokens, and an enum the field `variant` with the tokens of its body.
fn struct_fields(tokens: &[Token]) -> Vec<(String, String, Vec<Token>, Reach)> {
    let mut found = Vec::new();
    // An enum is one field, `variant`, with the tokens of its whole body, and the reach of the enum.
    for (at, token) in tokens.iter().enumerate() {
        if token != &Token::Word("enum".to_owned()) {
            continue;
        }
        let Some(Token::Word(name)) = tokens.get(at + 1) else {
            continue;
        };
        let Some(open) = tokens[at + 2..]
            .iter()
            .position(|token| token == &Token::Mark('{'))
            .map(|offset| at + 2 + offset)
        else {
            continue;
        };
        let (mut depth, mut end) = (0, open);
        for (offset, token) in tokens[open..].iter().enumerate() {
            match token {
                Token::Mark('{') => depth += 1,
                Token::Mark('}') => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = open + offset;
                break;
            }
        }
        let start = tokens[..at]
            .iter()
            .rposition(|token| matches!(token, Token::Mark(';' | '{' | '}')))
            .map_or(0, |at| at + 1);
        found.push((
            name.clone(),
            "variant".to_owned(),
            tokens[open + 1..end].to_vec(),
            reach_of(&tokens[start..at]),
        ));
    }
    for (at, token) in tokens.iter().enumerate() {
        if token != &Token::Word("struct".to_owned()) {
            continue;
        }
        let Some(Token::Word(name)) = tokens.get(at + 1) else {
            continue;
        };
        let Some(open) = tokens[at + 2..]
            .iter()
            .position(|token| matches!(token, Token::Mark('{' | ';')))
            .map(|offset| at + 2 + offset)
        else {
            continue;
        };
        if tokens[open] == Token::Mark(';') {
            let public = reach_of(&tokens[at + 2..open]);
            found.push((
                name.clone(),
                "0".to_owned(),
                tokens[at + 2..open].to_vec(),
                public,
            ));
            continue;
        }
        let (mut depth, mut field) = (1, Vec::new());
        let mut fields = Vec::new();
        for token in &tokens[open + 1..] {
            match token {
                Token::Mark('{') => depth += 1,
                Token::Mark('}') => depth -= 1,
                _ => {}
            }
            if depth == 0 || (depth == 1 && token == &Token::Mark(',')) {
                fields.push(std::mem::take(&mut field));
                if depth == 0 {
                    break;
                }
            } else {
                field.push(token.clone());
            }
        }
        for field in fields {
            let colon = (0..field.len()).find(|at| {
                field[*at] == Token::Mark(':')
                    && field.get(at + 1) != Some(&Token::Mark(':'))
                    && (*at == 0 || field[at - 1] != Token::Mark(':'))
            });
            if let Some(colon) = colon
                && let Some(Token::Word(label)) = colon.checked_sub(1).and_then(|at| field.get(at))
            {
                let public = reach_of(&field[..colon]);
                found.push((
                    name.clone(),
                    label.clone(),
                    field[colon + 1..].to_vec(),
                    public,
                ));
            }
        }
    }
    found
}

/// The faults of the file `shown` with text `source` against `PART_WRITES`, each as a line of
/// words, and what it uses: `(row, place)` of a place that lets it, `(CARRIED, row)` of a row of
/// `CARRIERS` and `(ALIASED, row)` of a row of `ALIASES` that it holds. A file names an owner type
/// if one word of its code is the type. A file fails where
/// - it names a type, or a field of `CARRIERS`, and no place lets it;
/// - it renames a type (`as`), or makes a `type` alias that `ALIASES` does not list;
/// - it has a field whose type holds an owner type and `CARRIERS` does not list it;
/// - a `use` of `state` has a glob anywhere in its tree, which lets a later line name a type that
///   the scan cannot see.
fn part_faults(shown: &str, source: &str, used: &mut BTreeSet<(usize, usize)>) -> Vec<String> {
    if PART_OWNERS.iter().any(|owner| shown.starts_with(owner)) {
        return Vec::new();
    }
    let code = code(source);
    let tokens = tokens(&code);
    let mut bad = Vec::new();
    let word = |at: usize, text: &str| tokens.get(at) == Some(&Token::Word(text.to_owned()));
    let row_of = |name: &str| PART_WRITES.iter().position(|(owner, _, _)| *owner == name);
    for (at, token) in tokens.iter().enumerate() {
        let Token::Word(name) = token else { continue };
        if name == "state"
            && tokens.get(at + 1) == Some(&Token::Mark(':'))
            && tokens.get(at + 2) == Some(&Token::Mark(':'))
        {
            // A `use` item: its `use` word comes after the last `;` before this word, whatever
            // stands before it (an attribute, a visibility, the start of a module).
            let in_use = tokens[..at]
                .iter()
                .rposition(|token| token == &Token::Word("use".to_owned()))
                .is_some_and(|u| !tokens[u..at].contains(&Token::Mark(';')));
            let mut depth = 0;
            let mut globbed = false;
            for token in &tokens[at + 3..] {
                match token {
                    Token::Mark('*') => globbed = true,
                    Token::Mark('{') => depth += 1,
                    Token::Mark('}') => depth -= 1,
                    Token::Mark(';') => break,
                    Token::Mark(',') if depth == 0 => break,
                    _ => {}
                }
                if depth < 0 || globbed {
                    break;
                }
            }
            if in_use && globbed {
                bad.push(format!(
                    "{shown}: a `use` of `state` has a glob in its tree, so a later line can \
                     name an owner type that the scan cannot see. Name each item"
                ));
            }
            continue;
        }
        let Some(row) = row_of(name) else { continue };
        if word(at + 1, "as") {
            bad.push(format!(
                "{shown}: renames `{name}` with `as`, which the scan cannot follow"
            ));
        }
        let mut back = at;
        let mut equal = false;
        while back > 0 {
            back -= 1;
            match &tokens[back] {
                Token::Mark(';' | '{' | '}') => break,
                Token::Mark('=') => equal = true,
                Token::Word(text) if text == "type" && equal => {
                    let alias = match tokens.get(back + 1) {
                        Some(Token::Word(alias)) => alias.as_str(),
                        _ => "",
                    };
                    match ALIASES
                        .iter()
                        .position(|(file, held, _)| *file == shown && *held == alias)
                    {
                        Some(index) => {
                            used.insert((ALIASED, index));
                        }
                        None => bad.push(format!(
                            "{shown}: a `type` alias `{alias}` of `{name}`, which hides the type \
                             from the files that name the alias"
                        )),
                    }
                    break;
                }
                _ => {}
            }
        }
        let_place(shown, row, &format!("`{name}`"), used, &mut bad);
    }
    let children = shown.ends_with("/lib.rs")
        || shown.ends_with("/main.rs")
        || shown.ends_with("/mod.rs")
        || tokens.windows(3).any(|three| {
            matches!(
                three,
                [Token::Word(first), Token::Word(_), Token::Mark(';')] if first == "mod"
            )
        });
    for (holder, field, kind, reach) in struct_fields(&tokens) {
        let reach = match reach {
            Reach::Private if children => Reach::Children,
            reach => reach,
        };
        if reach == Reach::Private {
            continue;
        }
        let Some(owner) = kind.iter().find_map(|token| match token {
            Token::Word(word) if row_of(word).is_some() => Some(word.clone()),
            _ => None,
        }) else {
            continue;
        };
        match CARRIERS.iter().position(|(held, label, kept, _, _, _)| {
            *held == holder && *label == field && *kept == owner
        }) {
            Some(index) if CARRIERS[index].3 != reach => bad.push(format!(
                "{shown}: the field `{field}` of `{holder}` reaches {reach:?}, and CARRIERS says {:?}",
                CARRIERS[index].3
            )),
            Some(index) => {
                used.insert((CARRIED, index));
            }
            None => bad.push(format!(
                "{shown}: the field `{field}` of `{holder}` holds `{owner}`, so a file writes the \
                 part through it and names no type. Add it to CARRIERS"
            )),
        }
    }
    for (index, (holder, label, owner, reach, followed, _)) in CARRIERS.iter().enumerate() {
        let needle = format!(".{label}");
        let destructured = tokens.iter().enumerate().any(|(at, token)| {
            token == &Token::Word((*holder).to_owned())
                && tokens.get(at + 1) == Some(&Token::Mark('{'))
                && {
                    let mut depth = 0;
                    let mut found = false;
                    for token in &tokens[at + 1..] {
                        match token {
                            Token::Mark('{') => depth += 1,
                            Token::Mark('}') => depth -= 1,
                            Token::Word(word) if depth == 1 && word == label => found = true,
                            _ => {}
                        }
                        if depth == 0 {
                            break;
                        }
                    }
                    found
                }
        });
        // A field that the scan follows by its name is named with a dot, or in a pattern or a
        // literal of its struct. Any other public field is followed by the name of its struct. A field
        // that only its crate or the files below its own reach is not followed by a name: a
        // struct of a common name, such as `Mode`, would name files with nothing to do with it.
        let named = if *followed {
            destructured
                || code.match_indices(&needle).any(|(at, _)| {
                    !code[at + needle.len()..]
                        .starts_with(|c: char| c.is_alphanumeric() || c == '_')
                })
        } else {
            *reach == Reach::Public && tokens.contains(&Token::Word((*holder).to_owned()))
        };
        if named && let Some(row) = row_of(owner) {
            let before = bad.len();
            let_place(
                shown,
                row,
                &format!("the carrier `{holder}::{label}` of `{owner}`"),
                used,
                &mut bad,
            );
            if bad.len() == before {
                used.insert((CARRIED, index));
            }
        }
    }
    bad.sort();
    bad.dedup();
    bad
}

/// The key in `used` of a row of `CARRIERS`, and of `ALIASES`.
const CARRIED: usize = usize::MAX - 1;
const ALIASED: usize = usize::MAX - 2;

/// The types of `state` that name a `PartLock` and are no owner type: the guard of a take, which
/// borrows the lock of its owner.
const BORROWERS: [&str; 1] = ["Taken"];

/// The owner types that hold a `PartLock` in the files of `crates/state/src`: the name of each
/// `struct` that has a field whose type has the word `PartLock`.
fn lock_holders(source: &str) -> Vec<String> {
    let tokens = tokens(&code(source));
    let mut found: Vec<String> = struct_fields(&tokens)
        .into_iter()
        .filter(|(_, _, kind, _)| kind.contains(&Token::Word("PartLock".to_owned())))
        .map(|(holder, _, _, _)| holder)
        .filter(|holder| !BORROWERS.contains(&holder.as_str()))
        .collect();
    found.dedup();
    found
}

/// The names of the parts in `crates/sqlite-base/src/part.rs`: the strings of `Part::name`.
fn part_names(part_source: &str) -> BTreeSet<String> {
    let body = part_source
        .split("pub fn name(self)")
        .nth(1)
        .and_then(|rest| rest.split("pub fn ").next())
        .unwrap_or_default();
    body.lines()
        .filter(|line| line.contains("=>"))
        .filter_map(|line| line.split('"').nth(1))
        .map(str::to_owned)
        .collect()
}

/// Each owner type of a part is a row of `PART_WRITES`, and no row is for a type that holds no
/// lock; each row has its part, and the rows with `PARTS_OUTSIDE_STATE` are the parts of
/// `sqlite-base`;
/// every file that names a type has a place that lets it; each place, carrier and alias is used.
#[test]
fn only_the_listed_files_name_the_owner_types_of_the_parts() {
    let files = files(&root());
    let mut holders = BTreeSet::new();
    for (shown, source) in &files {
        if shown.starts_with("crates/state/src/") {
            holders.extend(lock_holders(source));
        }
    }
    let rows: BTreeSet<String> = PART_WRITES
        .iter()
        .map(|(owner, _, _)| (*owner).to_owned())
        .collect();
    assert_eq!(
        holders, rows,
        "the types of `state` that hold a part lock and the rows of PART_WRITES differ"
    );
    let named = part_names(
        &files
            .iter()
            .find(|(shown, _)| shown == "crates/sqlite-base/src/part.rs")
            .expect("the file of the parts")
            .1,
    );
    let mut listed: Vec<&str> = PART_WRITES.iter().map(|(_, part, _)| *part).collect();
    listed.extend(PARTS_OUTSIDE_STATE.iter().map(|(part, _, _)| *part));
    listed.sort_unstable();
    assert_eq!(
        listed,
        named.iter().map(String::as_str).collect::<Vec<_>>(),
        "the parts of PART_WRITES and PARTS_OUTSIDE_STATE differ from the parts of sqlite-base"
    );
    let mut used = BTreeSet::new();
    let mut bad = Vec::new();
    for (shown, source) in &files {
        bad.extend(part_faults(shown, source, &mut used));
    }
    assert!(
        bad.is_empty(),
        "a file names an owner type of a part, and PART_WRITES does not let it:\n{}",
        bad.join("\n")
    );
    let mut idle = Vec::new();
    for (row, (owner, _, places)) in PART_WRITES.iter().enumerate() {
        for (place, (path, reason)) in places.iter().enumerate() {
            if !used.contains(&(row, place)) {
                idle.push(format!("`{path}` names `{owner}` ({reason})"));
            }
        }
    }
    for (index, (holder, field, owner, _, _, reason)) in CARRIERS.iter().enumerate() {
        if !used.contains(&(CARRIED, index)) {
            idle.push(format!(
                "no field `{field}` of `{holder}` holds `{owner}` ({reason})"
            ));
        }
    }
    for (index, (file, alias, reason)) in ALIASES.iter().enumerate() {
        if !used.contains(&(ALIASED, index)) {
            idle.push(format!("`{file}` has no alias `{alias}` ({reason})"));
        }
    }
    assert!(
        idle.is_empty(),
        "PART_WRITES, CARRIERS or ALIASES lists what no file has:\n{}",
        idle.join("\n")
    );
}

/// A source that breaks a rule of `PART_WRITES` fails, each for its own reason, and a source that
/// keeps the rules passes. Breaks: a file with no place; a place of another type; a place read as
/// a part of a path; a rename with `as`; a `type` alias, public or private, at the root of a
/// module or not; a glob of `state` in every place of a `use` tree; a field that holds a type and
/// is no carrier (a private field is no carrier); a use of a carrier in a file with no place. A name in a comment or a string is
/// no name, and a word that holds a type as a part, such as `AuthStoreError`, is another name.
#[test]
fn a_source_that_names_an_owner_type_without_a_place_fails() {
    let nowhere = "crates/zone-store/src/new.rs";
    let setup = "crates/api/src/setup.rs";
    let fails: [(&str, &str, &str, &str); 30] = [
        (
            "a file with no place",
            nowhere,
            "fn f(store: &state::AuthStore) {}",
            "no place of PART_WRITES for `AuthStore`",
        ),
        (
            "a place of another type",
            setup,
            "fn f(store: &state::ControlStore) {}",
            "no place of PART_WRITES for `ControlStore`",
        ),
        (
            "a file next to a place that is a file",
            "crates/api/src/setup_more.rs",
            "use state::AuthStore;",
            "no place of PART_WRITES for `AuthStore`",
        ),
        (
            "a record times store",
            nowhere,
            "fn f(store: RecordTimes) {}",
            "no place of PART_WRITES for `RecordTimes`",
        ),
        (
            "a witness",
            nowhere,
            "fn f(store: SerialWitness) {}",
            "no place of PART_WRITES for `SerialWitness`",
        ),
        (
            "a rename with as",
            setup,
            "use state::AuthStore as Accounts;",
            "renames `AuthStore`",
        ),
        (
            "a public type alias",
            setup,
            "pub type Accounts = std::sync::Arc<state::AuthStore>;",
            "a `type` alias `Accounts` of `AuthStore`",
        ),
        (
            "a private type alias at the root of a module",
            setup,
            "type Accounts = std::sync::Arc<state::AuthStore>;",
            "a `type` alias `Accounts` of `AuthStore`",
        ),
        (
            "an alias with generics",
            "tadoru/src/accounts.rs",
            "type Other<'a> = Box<dyn Fn(&AuthStore) + 'a>;",
            "a `type` alias `Other` of `AuthStore`",
        ),
        (
            "a glob of state",
            setup,
            "use state::*;",
            "has a glob in its tree",
        ),
        (
            "a glob of state in a group",
            setup,
            "use state::{StoreError, control::*};",
            "has a glob in its tree",
        ),
        (
            "a glob below a module of state",
            setup,
            "use state::control::*;",
            "has a glob in its tree",
        ),
        (
            "a glob below state in a nested group",
            setup,
            "pub use crate::{other, state::{auth::*, StoreError}};",
            "has a glob in its tree",
        ),
        (
            "a field that holds a type, and no carrier",
            setup,
            "pub struct Held { pub store: std::sync::Arc<state::AuthStore> }",
            "the field `store` of `Held` holds `AuthStore`",
        ),
        (
            "a tuple struct that holds a type",
            setup,
            "pub struct Held(pub state::SerialWitness);",
            "the field `0` of `Held` holds `SerialWitness`",
        ),
        (
            "a carrier of another type",
            setup,
            "pub struct ApiState { pub auth: state::ControlStore }",
            "the field `auth` of `ApiState` holds `ControlStore`",
        ),
        (
            "a use of a carrier in a file with no place",
            nowhere,
            "fn f(state: &ApiState) { state.auth.start(); }",
            "names the carrier `ApiState::auth` of `AuthStore`, and no place of PART_WRITES for `AuthStore`",
        ),
        (
            "a use of a carrier on the next line",
            nowhere,
            "fn f(state: &ApiState) { state\n    .auth\n    .start(); }",
            "names the carrier `ApiState::auth` of `AuthStore`, and no place of PART_WRITES for `AuthStore`",
        ),
        (
            "a use of a carrier in a file of another type",
            "crates/api/src/entity_tag.rs",
            "fn f(state: &ApiState) { state.auth.start(); }",
            "names the carrier `ApiState::auth` of `AuthStore`, and no place of PART_WRITES for `AuthStore`",
        ),
        (
            "a glob under pub(crate)",
            setup,
            "pub(crate) use state::control::*;",
            "has a glob in its tree",
        ),
        (
            "a glob under an attribute",
            setup,
            "#[allow(unused_imports)] use state::auth::*;",
            "has a glob in its tree",
        ),
        (
            "a glob in the first use of a module",
            setup,
            "mod inner { use state::auth::*; }",
            "has a glob in its tree",
        ),
        (
            "a glob in a use after other items",
            setup,
            "fn f() {} struct A; pub use state::{auth::Account, control::*};",
            "has a glob in its tree",
        ),
        (
            "the name of the struct of a carrier that is not followed by field",
            "tadoru/src/cli/new.rs",
            "fn f(restore: &config::WitnessRestore) {}",
            "names the carrier `WitnessRestore::copy` of `SerialWitness`, and no place",
        ),
        (
            "a destructuring pattern of a followed carrier",
            nowhere,
            "fn f(ApiState { auth, .. }: ApiState) {}",
            "names the carrier `ApiState::auth` of `AuthStore`, and no place",
        ),
        (
            "a literal of a followed carrier",
            nowhere,
            "fn f() -> ApiState { ApiState { auth: make(), other: 1 } }",
            "names the carrier `ApiState::auth` of `AuthStore`, and no place",
        ),
        (
            "an enum that holds a type in a variant",
            setup,
            "pub enum Held { Own(std::sync::Arc<state::AuthStore>), None }",
            "the field `variant` of `Held` holds `AuthStore`",
        ),
        (
            "a struct variant of an enum",
            setup,
            "pub(crate) enum Held { Own { store: state::AuthStore } }",
            "the field `variant` of `Held` holds `AuthStore`",
        ),
        (
            "a private field in a file with child modules",
            "crates/api/src/zones/tests.rs",
            "mod inner;\nstruct Kept { store: state::SerialWitness }",
            "the field `store` of `Kept` holds `SerialWitness`",
        ),
        (
            "a private field in a crate root",
            "crates/api/src/lib.rs",
            "struct Kept { store: state::AuthStore }",
            "the field `store` of `Kept` holds `AuthStore`",
        ),
    ];
    for (what, shown, source, reason) in fails {
        let found = part_faults(shown, source, &mut BTreeSet::new());
        assert!(
            found.iter().any(|line| line.contains(reason)),
            "{what}: {shown}: {source}: {found:?}"
        );
    }
    let passes = [
        (setup, "use state::AuthStore;"),
        (
            "crates/api/src/routes/accounts_tests.rs",
            "use state::AuthStore;",
        ),
        (setup, "// state::ControlStore\nfn f() {}"),
        (setup, "const A: &str = \"state::ControlStore\";"),
        (setup, "use state::AuthStoreError;"),
        (setup, "use state::{StoreError, Token};"),
        (setup, "use state::{StoreError, Token}; use other::*;"),
        (setup, "use std::{state::A, io::*};"),
        (setup, "fn f() { let a = state::count() * 2; }"),
        (setup, "struct Job { id: u32, name: String }"),
        (
            "tadoru/src/cli/tests/restore_serials.rs",
            "struct Kept { store: state::SerialWitness }",
        ),
        (setup, "mod inner { use state::{AuthStore, StoreError}; }"),
        (
            setup,
            "#[allow(unused)] pub(crate) use state::{StoreError, Token};",
        ),
        (setup, "enum Kind { A, B(u8) }"),
        (
            "crates/config/src/command/new.rs",
            "fn f(restore: &WitnessRestore, t: ToDrain) {}",
        ),
        (
            "tadoru/src/accounts.rs",
            "type Job<'a> = Box<dyn FnOnce(&AuthStore) -> Result<(), String> + 'a>;",
        ),
        (
            "crates/api/src/routes/session.rs",
            "fn f(state: &ApiState) { state.auth.start(); }",
        ),
        (setup, "fn f(state: &ApiState) { state.authority.start(); }"),
        ("crates/state/src/auth.rs", "pub struct AuthStore;"),
        ("crates/sqlite-base/src/part.rs", "Self::RecordTimes => 1,"),
    ];
    for (shown, source) in passes {
        let found = part_faults(shown, source, &mut BTreeSet::new());
        assert!(found.is_empty(), "{shown}: {source}: {found:?}");
    }
    let mut used = BTreeSet::new();
    part_faults(
        "crates/api/src/lib.rs",
        "pub struct ApiState { pub auth: Arc<state::AuthStore> }",
        &mut used,
    );
    assert!(used.contains(&(CARRIED, 0)), "a carrier is marked used");
}

/// A struct with any field whose type has `PartLock` holds a lock, as a plain field, a wrapped one,
/// and a tuple field do; a struct with none, and a name in a comment, do not. The names of the
/// parts are read from the source of `sqlite-base`.
#[test]
fn a_lock_holder_without_a_row_is_found() {
    let source = "pub struct QueryLog { connection: PartLock, path: PathBuf }\n\
                  pub struct Other { connection: Mutex<Connection> }\n\
                  pub struct Wrapped { lock: Arc<PartLock>, n: u8 }\n\
                  pub struct Named { lock: PartLock }\n\
                  pub struct Pair(PartLock, u8);\n\
                  pub struct Taken<'a> { lock: &'a PartLock }\n\
                  // pub struct Gone { connection: PartLock }\n";
    assert_eq!(
        lock_holders(source),
        ["QueryLog", "Wrapped", "Named", "Pair"]
    );
    assert!(lock_holders("struct A { lock: Mutex<u8> }").is_empty());
    let parts = "pub fn name(self) -> &'static str {\n match self {\n  Self::Auth => \"auth\",\n \
                 Self::Control => \"control\",\n }\n}\npub fn tables(self) {\n x => \"no\",\n}\n";
    assert_eq!(
        part_names(parts).into_iter().collect::<Vec<_>>(),
        ["auth", "control"]
    );
}
