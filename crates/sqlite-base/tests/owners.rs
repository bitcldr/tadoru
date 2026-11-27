//! Who opens each SQLite store, and who gets a raw connection.
//!
//! The open of this crate hands out a raw `rusqlite::Connection`. Each store has one owner, the
//! crate whose type opens it for writes: `state` owns `control.sqlite`, `auth.sqlite`,
//! `serials.sqlite`, `record_times.sqlite` and `owner.sqlite`, and `query-log` owns
//! `telemetry.sqlite`. The backup, the restore and the rewrite of `state` reach every store as an
//! administrator. And no production path of either crate hands a connection to another crate.
//!
//! The test reads the sources of the two crates as text, with the code of the tests left out, and
//! holds two lists to them. Where it cannot resolve a form, it refuses the form rather than let it
//! through.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The only items that hand out a connection: four hooks and fixtures of the tests, each behind
/// the feature `test-support` and debug assertions, each in the crate that owns its store. By the
/// file and the item: the lock of the command log and of the serial witness, an older ledger for
/// the tests of a restore, and a held read of the query log, for a restore and for a table that no
/// reader of the log shows.
const EXPOSED: [(&str, &str); 4] = [
    ("crates/state/src/control.rs", "lock_for_tests"),
    ("crates/state/src/control.rs", "open_through"),
    ("crates/state/src/witness.rs", "lock_for_tests"),
    ("crates/query-log/src/lib.rs", "hold_read"),
];

/// Who may open a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The crate that owns the store, in the module of the store.
    Owner(&'static str),
    /// The backup, the restore or the rewrite of `state`, which reach every store.
    Administrator,
}

/// Each production site that opens a connection, by its file, the function that holds it, and
/// why it may. A site that is not here fails, and so does a row that matches no site.
const SITES: &[(&str, &str, Role)] = &[
    (
        "crates/state/src/auth.rs",
        "open",
        Role::Owner("auth.sqlite"),
    ),
    (
        "crates/state/src/auth.rs",
        "break_table",
        Role::Owner("auth.sqlite"),
    ),
    (
        "crates/state/src/auth.rs",
        "hold_writes",
        Role::Owner("auth.sqlite"),
    ),
    (
        "crates/state/src/control.rs",
        "open",
        Role::Owner("control.sqlite"),
    ),
    (
        "crates/state/src/control.rs",
        "open_read_only",
        Role::Owner("control.sqlite"),
    ),
    (
        "crates/state/src/control.rs",
        "version_read_only",
        Role::Owner("control.sqlite"),
    ),
    (
        "crates/state/src/owner.rs",
        "take",
        Role::Owner("owner.sqlite"),
    ),
    (
        "crates/state/src/owner.rs",
        "take_existing",
        Role::Owner("owner.sqlite"),
    ),
    (
        "crates/state/src/record_times.rs",
        "open_at_start",
        Role::Owner("record_times.sqlite"),
    ),
    (
        "crates/state/src/record_times.rs",
        "read_whole",
        Role::Owner("record_times.sqlite"),
    ),
    (
        "crates/state/src/record_times.rs",
        "make_new",
        Role::Owner("record_times.sqlite"),
    ),
    (
        "crates/state/src/witness.rs",
        "open",
        Role::Owner("serials.sqlite"),
    ),
    (
        "crates/state/src/witness/start.rs",
        "look",
        Role::Owner("serials.sqlite"),
    ),
    (
        "crates/state/src/witness/start.rs",
        "probe",
        Role::Owner("serials.sqlite"),
    ),
    (
        "crates/state/src/witness/start.rs",
        "make_lost",
        Role::Owner("serials.sqlite"),
    ),
    (
        "crates/state/src/backup.rs",
        "write_reporting",
        Role::Administrator,
    ),
    (
        "crates/state/src/rewrite.rs",
        "untouched",
        Role::Administrator,
    ),
    (
        "crates/state/src/rewrite/hold.rs",
        "rewrite_spec",
        Role::Administrator,
    ),
    (
        "crates/query-log/src/lib.rs",
        "write_old_log",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "open",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/writer/opening.rs",
        "open_in_thread",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "settle",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "alter_log",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "hold_read",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open_committing_with",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open_committing_within",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/gate.rs",
        "version",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/mount.rs",
        "read_only",
        Role::Owner("telemetry.sqlite"),
    ),
    // The probe of the move aside of a damaged query log: a connection that folds the write-ahead
    // log in and closes, so the start can tell whether another process holds the file.
    (
        "crates/query-log/src/damage.rs",
        "unheld",
        Role::Owner("telemetry.sqlite"),
    ),
    // A fixture of the tests behind `test-support` and debug assertions: a whole query log at
    // version 19, which the damage of the tests then writes over.
    (
        "crates/query-log/src/testing.rs",
        "whole_at_nineteen",
        Role::Owner("telemetry.sqlite"),
    ),
];

/// The module of each store: the files whose path starts so may own it.
const MODULES: [(&str, &str); 6] = [
    ("auth.sqlite", "crates/state/src/auth"),
    ("control.sqlite", "crates/state/src/control"),
    ("owner.sqlite", "crates/state/src/owner"),
    ("record_times.sqlite", "crates/state/src/record_times"),
    ("serials.sqlite", "crates/state/src/witness"),
    ("telemetry.sqlite", "crates/query-log/src/"),
];

/// The calls that open a SQLite connection: those of `rusqlite`, and the open functions of this
/// crate.
const OPENS: [&str; 7] = [
    "Connection::open",
    "open_as(",
    "open_versioned(",
    "open_committing_with(",
    "open_committing_within(",
    "online_backup(",
    "open::open(",
];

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

/// The start of each attribute of a test, built from parts so that a scan of the sources for
/// attributes does not take them for one.
fn test_attributes() -> [String; 2] {
    [
        concat!("#[", "cfg", "(test)]").to_owned(),
        concat!("#[", "cfg", "(all(test,").to_owned(),
    ]
}

/// The byte ranges of the items behind an attribute of a test: a module, a function, an `impl`, a
/// type. An attribute on a statement or a field marks no item.
fn test_items(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for pattern in test_attributes() {
        for (start, _) in text.match_indices(&pattern) {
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

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The production files of `state` and `query-log`, by their path under the repository, with
/// their text. A file of tests by its name, and a module that its parent declares behind an
/// attribute of a test, are left out.
fn production_files() -> Vec<(String, String)> {
    let mut all = Vec::new();
    for base in ["crates/state/src", "crates/query-log/src"] {
        let mut walk = vec![root().join(base)];
        while let Some(directory) = walk.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    all.push(path);
                }
            }
        }
    }
    let mut test_modules = BTreeSet::new();
    for path in &all {
        let text = std::fs::read_to_string(path).unwrap();
        let children = match path.file_name().unwrap().to_str().unwrap() {
            "lib.rs" | "mod.rs" => path.parent().unwrap().to_path_buf(),
            _ => path.with_extension(""),
        };
        for (start, end) in test_items(&text) {
            let item = &text[start..end];
            if let Some(name) = item
                .split_whitespace()
                .skip_while(|word| *word != "mod")
                .nth(1)
                .and_then(|name| name.strip_suffix(';'))
            {
                test_modules.insert(children.join(name));
            }
        }
    }
    let mut files = Vec::new();
    for path in all {
        let name = path.file_name().unwrap().to_string_lossy();
        let is_test = name.ends_with("_tests.rs")
            || name == "tests.rs"
            || path.components().any(|part| part.as_os_str() == "tests")
            || test_modules
                .iter()
                .any(|module| path.with_extension("") == *module || path.starts_with(module));
        if is_test {
            continue;
        }
        let shown = path
            .strip_prefix(root())
            .unwrap()
            .display()
            .to_string()
            .replace('\\', "/");
        files.push((shown, std::fs::read_to_string(&path).unwrap()));
    }
    files.sort();
    files
}

/// The names under which `text` knows `Connection`: the name, and each alias of a `use`.
fn connection_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::from(["Connection".to_owned()]);
    for (at, _) in text.match_indices("Connection as ") {
        let alias: String = text[at + "Connection as ".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !alias.is_empty() {
            names.insert(alias);
        }
    }
    names
}

/// Whether `signature` names one of `names` as a whole word.
fn names_one(signature: &str, names: &BTreeSet<String>) -> bool {
    names.iter().any(|name| {
        signature.match_indices(name.as_str()).any(|(at, _)| {
            let before = signature[..at].chars().next_back();
            let after = signature[at + name.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    })
}

/// The items of `text` outside the tests that hand out a connection, by their name: a `pub`
/// function whose return or callback names one, a `pub` field, type, static or constant of one,
/// a `pub use` of one, and a `pub use` with a glob in a file that knows the type, which the scan
/// cannot resolve.
fn exposures(text: &str) -> Vec<String> {
    let names = connection_names(text);
    let tests = test_items(text);
    let mut found = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        if tests.iter().any(|(from, to)| (*from..*to).contains(&start)) {
            continue;
        }
        let trimmed = line.trim_start();
        let Some(item) = trimmed.strip_prefix("pub ") else {
            continue;
        };
        let at = start + (line.len() - trimmed.len());
        // A function, a type, a static, a constant and a re-export run to their body or their end.
        // A field ends with its line.
        let whole = ["fn ", "use ", "type ", "static ", "const ", "struct "]
            .iter()
            .any(|word| item.starts_with(word));
        let end = match whole {
            true => text[at..]
                .find(['{', ';'])
                .map_or(text.len(), |offset| at + offset),
            false => start + line.len(),
        };
        let signature = &text[at..end];
        if let Some(rest) = item.strip_prefix("fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let returned = signature.split_once("->").map_or("", |(_, ret)| ret);
            let callback = ["Fn(", "FnMut(", "FnOnce("]
                .iter()
                .filter_map(|word| signature.find(word))
                .any(|from| names_one(&signature[from..], &names));
            if names_one(returned, &names) || callback {
                found.push(name);
            }
        } else if item.starts_with("use ") {
            let known = names.iter().any(|name| text.contains(name.as_str()));
            if signature.contains('*') && known {
                found.push(String::from("a glob re-export"));
            } else if names_one(signature, &names) {
                found.push(String::from("a re-export"));
            }
        } else if let Some(rest) = item.strip_prefix("struct ") {
            // A tuple struct hands out what a `pub` field of it holds. A private field keeps it.
            let fields = rest.split_once('(').map_or("", |(_, fields)| fields);
            let open = fields
                .split(',')
                .any(|field| field.trim_start().starts_with("pub ") && names_one(field, &names));
            if open {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                found.push(name);
            }
        } else if names_one(signature, &names) {
            let name: String = item
                .trim_start_matches("type ")
                .trim_start_matches("static ")
                .trim_start_matches("const ")
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            found.push(name);
        }
    }
    found
}

/// The sites of `text` outside the tests that open a connection, by the function that holds each.
fn opening_sites(text: &str) -> Vec<String> {
    let tests = test_items(text);
    let mut found = Vec::new();
    for call in OPENS {
        for (at, _) in text.match_indices(call) {
            if tests.iter().any(|(from, to)| (*from..*to).contains(&at)) {
                continue;
            }
            let line_start = text[..at].rfind('\n').map_or(0, |end| end + 1);
            let line = text[line_start..]
                .lines()
                .next()
                .unwrap_or_default()
                .trim_start();
            // A comment, and the definition of a function of that name, open nothing.
            if line.starts_with("//") || line.contains("fn ") {
                continue;
            }
            let Some(function) = text[..at].rmatch_indices("fn ").find_map(|(start, _)| {
                let name: String = text[start + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                (!name.is_empty()).then_some(name)
            }) else {
                found.push(String::from("a site outside any function"));
                continue;
            };
            found.push(function);
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Only the four hooks of the tests hand out a connection, and each is found. Break: give
/// `ControlStore` a `pub fn connection(&self) -> &Connection`, and this fails.
#[test]
fn only_the_hooks_of_the_tests_hand_out_a_connection() {
    let mut problems = Vec::new();
    let mut matched = vec![false; EXPOSED.len()];
    for (path, text) in production_files() {
        for item in exposures(&text) {
            match EXPOSED
                .iter()
                .position(|(file, name)| path == *file && item == *name)
            {
                Some(index) => matched[index] = true,
                None => problems.push(format!("{path}: {item} hands out a connection")),
            }
        }
    }
    for (index, (file, name)) in EXPOSED.iter().enumerate() {
        if !matched[index] {
            problems.push(format!("{file}: {name} is listed and not found"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Each site that opens a connection is a row of `SITES`, each row matches a site, and an owner
/// opens only from the module of its store. Break: a `Connection::open` of `control.sqlite` in
/// `state::witness`, and this fails.
#[test]
fn each_store_is_opened_by_its_owner_or_an_administrator() {
    let mut problems = Vec::new();
    let mut matched = vec![false; SITES.len()];
    for (path, text) in production_files() {
        for function in opening_sites(&text) {
            match SITES
                .iter()
                .position(|(file, name, _)| path == *file && function == *name)
            {
                Some(index) => matched[index] = true,
                None => problems.push(format!(
                    "{path}: {function} opens a store and is not listed"
                )),
            }
        }
    }
    for (index, (file, function, role)) in SITES.iter().enumerate() {
        if !matched[index] {
            problems.push(format!("{file}: {function} is listed and opens nothing"));
        }
        if let Role::Owner(store) = role {
            let module = MODULES
                .iter()
                .find(|(name, _)| name == store)
                .map(|(_, module)| *module)
                .unwrap();
            if !file.starts_with(module) {
                problems.push(format!("{file}: {function} opens {store} outside {module}"));
            }
        }
        if *role == Role::Administrator
            && !["crates/state/src/backup", "crates/state/src/rewrite"]
                .iter()
                .any(|admin| file.starts_with(admin))
        {
            problems.push(format!("{file}: {function} is no backup and no rewrite"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The scans find each form that the rules forbid, and leave alone the hooks behind their gate,
/// a parameter of a connection, and the code of the tests. The fixtures write the attribute of a
/// test as `CFG`, for the reason of [`test_attributes`].
#[test]
fn the_scans_find_each_forbidden_form() {
    let fixture = |text: &str| text.replace("CFG", "cfg");
    for exposing in [
        "impl S {\n    pub fn connection(&self) -> &Connection {\n        &self.c\n    }\n}\n",
        "use rusqlite::Connection as Db;\npub fn db(&self) -> &Db {\n    &self.c\n}\n",
        "use rusqlite::{Connection as Raw, params};\npub struct S {\n    pub raw: Raw,\n}\n",
        "use rusqlite::Connection;\npub use inner::*;\n",
        "pub fn with(&self, f: impl Fn(&Connection)) {\n    f(&self.c)\n}\n",
        "pub type Held = std::sync::MutexGuard<'static, Connection>;\n",
        "pub struct Open(pub Connection);\n",
        "#[CFG(any(test, all(debug_assertions, feature = \"test-support\")))]\n\
         pub fn lock_for_tests(&self) -> &Connection {\n    &self.c\n}\n",
    ] {
        assert!(!exposures(&fixture(exposing)).is_empty(), "{exposing}");
    }
    for harmless in [
        "pub fn count(connection: &Connection) -> u64 {\n    0\n}\n",
        "pub(crate) fn connection(&self) -> &Connection {\n    &self.c\n}\n",
        "#[CFG(test)]\nmod tests {\n    pub fn c() -> Connection {\n        todo()\n    }\n}\n",
        "pub use inner::*;\n",
        "pub struct Held<'a>(std::sync::MutexGuard<'a, Connection>);\n",
    ] {
        assert!(exposures(&fixture(harmless)).is_empty(), "{harmless}");
    }

    let second_writer = "fn record(root: &Path) {\n    \
                         let c = Connection::open(root.join(\"telemetry.sqlite\"));\n}\n";
    assert_eq!(opening_sites(second_writer), vec!["record".to_owned()]);
    let direct =
        "fn peek(path: &Path) {\n    let c = rusqlite::Connection::open_with_flags(path, f);\n}\n";
    assert_eq!(opening_sites(direct), vec!["peek".to_owned()]);
    let through_a_variable = "fn make(root: &Path, name: &str) {\n    let file = root.join(name);\n    \
                              open_as(&file, Durability::Relaxed, Freed::Left, M);\n}\n";
    assert_eq!(opening_sites(through_a_variable), vec!["make".to_owned()]);
    let in_a_test = fixture(
        "#[CFG(test)]\nmod tests {\n    fn t() {\n        Connection::open(\"x\");\n    }\n}\n",
    );
    assert!(opening_sites(&in_a_test).is_empty());
    let a_definition = "pub fn open_as(path: &Path) -> Connection {\n    todo()\n}\n";
    assert!(opening_sites(a_definition).is_empty());
    // A site of a function that the table does not list fails the table: the second writer of
    // the query log in the module of the witness.
    assert!(
        !SITES
            .iter()
            .any(|(file, name, _)| *file == "crates/state/src/witness.rs" && *name == "record")
    );
}
