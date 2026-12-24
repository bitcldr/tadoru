//! Where the names of the four files of an older build may stand. A build before the state file
//! kept the accounts, the ledger, the serial witness and the times of records, each in a file of
//! its own (`state::older_build` has the names). This build keeps each as a part of `state.sqlite`
//! and never opens those files, so a message, a comment, a test or a page of the manual that still
//! names one as a place of today is stale.
//!
//! The scan reads every Rust, TOML, shell, workflow and Markdown file of the repository, and a name
//! may stand only where an exception lists the exact text, with how many times it stands in the
//! file and why. An exception is no exemption of a file: the text of each is cut out, and what is
//! left of the file must name none of the four. A text that stands more or less often than listed,
//! and one that stands nowhere, fail too.
//!
//! A use of a constant of `state::older_build` outside that module is no text of its own, so the scan
//! counts each use too, file by file, with a reason. A message that takes its name from a constant
//! names a file of an older build as a place of today as much as a literal does, so a new use fails
//! until a person lists it. A constant is used only in the qualified form `older_build::NAME`: any
//! import of it, grouped, glob or renamed, and any alias of the module, fails, because a use with no
//! `older_build::` before it would pass the count.
//!
//! The tests plant a stale message in a file that has an exception and in a file that has none,
//! one more copy of an excepted text, and an exception of a text that is gone. Each must fail.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use state::older_build::{AUTH, CONTROL, FILES, RECORD_TIMES, SERIALS};

/// One place where a name may stand: the file, the exact text, how many times the file holds
/// it, and why.
struct Place {
    file: &'static str,
    text: String,
    count: usize,
    why: &'static str,
}

/// The names stand where this build still writes or reads an entry of an archive under `parts/`.
const ENTRY: &str = "a name of an entry of an archive, which this build still writes and reads";

/// The names stand where this build says what an older build kept, and what to do with it.
const OLDER: &str = "the words about a file of an older build, which a start warns of";

/// The places that stay for good.
fn places() -> Vec<Place> {
    let at = |file, text: String, count, why| Place {
        file,
        text,
        count,
        why,
    };
    vec![
        // The one place of each name.
        at(
            "crates/state/src/older_build.rs",
            format!("pub const AUTH: &str = \"{AUTH}\";"),
            1,
            "the constant that every other place uses",
        ),
        at(
            "crates/state/src/older_build.rs",
            format!("pub const CONTROL: &str = \"{CONTROL}\";"),
            1,
            "the constant that every other place uses",
        ),
        at(
            "crates/state/src/older_build.rs",
            format!("pub const SERIALS: &str = \"{SERIALS}\";"),
            1,
            "the constant that every other place uses",
        ),
        at(
            "crates/state/src/older_build.rs",
            format!("pub const RECORD_TIMES: &str = \"{RECORD_TIMES}\";"),
            1,
            "the constant that every other place uses",
        ),
        // The entries of an archive.
        at(
            "crates/state/src/state_file/accounts.rs",
            format!("pub const ACCOUNTS_ENTRY_NAME: &str = \"{AUTH}\";"),
            1,
            ENTRY,
        ),
        at(
            "crates/state/src/state_file/ledger.rs",
            format!("pub const LEDGER_ENTRY_NAME: &str = \"{CONTROL}\";"),
            1,
            ENTRY,
        ),
        at(
            "crates/state/src/state_file/serials.rs",
            format!("pub const WITNESS_ENTRY_NAME: &str = \"{SERIALS}\";"),
            1,
            ENTRY,
        ),
        // The paths `parts/<name>` in the words and the tests of the backup and the restore.
        at(
            "crates/state/src/backup.rs",
            format!("parts/{AUTH}"),
            2,
            ENTRY,
        ),
        at(
            "crates/state/src/backup.rs",
            format!("parts/{CONTROL}"),
            2,
            ENTRY,
        ),
        at(
            "crates/state/src/backup.rs",
            format!("parts/{SERIALS}"),
            2,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/parts.rs",
            format!("parts/{AUTH}"),
            1,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/parts.rs",
            format!("parts/{CONTROL}"),
            1,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/parts.rs",
            format!("parts/{SERIALS}"),
            1,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/tests.rs",
            format!("parts/{AUTH}"),
            3,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/tests.rs",
            format!("parts/{CONTROL}"),
            3,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/tests.rs",
            format!("parts/{SERIALS}"),
            2,
            ENTRY,
        ),
        at(
            "crates/state/src/backup/witness_copy_tests.rs",
            format!("parts/{SERIALS}"),
            2,
            ENTRY,
        ),
        at(
            "crates/state/src/publish/tests/restore.rs",
            format!("parts/{AUTH}"),
            2,
            ENTRY,
        ),
        at(
            "manual/server/backup.md",
            format!("parts/{SERIALS}"),
            1,
            ENTRY,
        ),
        at("manual/server/cli.md", format!("parts/{SERIALS}"), 1, ENTRY),
        at(
            "manual/server/databases.md",
            format!("parts/{AUTH}"),
            2,
            ENTRY,
        ),
        at(
            "manual/server/databases.md",
            format!("parts/{CONTROL}"),
            2,
            ENTRY,
        ),
        at(
            "manual/server/databases.md",
            format!("parts/{SERIALS}"),
            2,
            ENTRY,
        ),
        at(
            "manual/server/troubleshooting.md",
            format!("parts/{AUTH}"),
            1,
            ENTRY,
        ),
        at(
            "manual/server/troubleshooting.md",
            format!("parts/{CONTROL}"),
            1,
            ENTRY,
        ),
        at(
            "tadoru/src/cli/archive.rs",
            format!("parts/{SERIALS}"),
            1,
            ENTRY,
        ),
        at(
            "tadoru/src/cli/restore.rs",
            format!("parts/{CONTROL}"),
            1,
            ENTRY,
        ),
        at(
            "tadoru/src/cli/tests/restore.rs",
            format!("parts/{AUTH}"),
            1,
            ENTRY,
        ),
        at(
            "tadoru/src/cli/tests/restore_times.rs",
            format!("parts/{CONTROL}"),
            1,
            ENTRY,
        ),
        // The words about a file of an older build.
        at(
            "manual/server/databases.md",
            format!("`{CONTROL}` or `{SERIALS}` of an older build"),
            1,
            OLDER,
        ),
        at(
            "manual/server/databases.md",
            format!("in a file of its own, `{SERIALS}`."),
            1,
            OLDER,
        ),
        at(
            "manual/server/databases.md",
            format!("Delete `{SERIALS}` once"),
            1,
            OLDER,
        ),
        at(
            "manual/server/databases.md",
            format!("in a file of its own, `{CONTROL}`."),
            1,
            OLDER,
        ),
        at(
            "manual/server/databases.md",
            format!("An archive of that build names `{CONTROL}`"),
            1,
            OLDER,
        ),
        at(
            "manual/server/troubleshooting.md",
            format!("in a file of its own, `{SERIALS}`."),
            1,
            OLDER,
        ),
        at(
            "manual/server/troubleshooting.md",
            format!("Delete `{SERIALS}` once"),
            1,
            OLDER,
        ),
        at(
            "manual/server/accounts.md",
            format!("in a file of its own, `{AUTH}`, is"),
            1,
            OLDER,
        ),
        at(
            "manual/server/accounts.md",
            format!("name begins with `{AUTH}.`"),
            1,
            OLDER,
        ),
        at(
            "manual/server/troubleshooting.md",
            format!("name begins with `{AUTH}.`"),
            1,
            OLDER,
        ),
    ]
}

/// Why a file uses a constant of `state::older_build`.
const FIND: &str = "the start looks for a file of an older build, to warn of it or to leave it be";
const ARCH: &str = "the refusal or the names of an archive of an older build";
const TEST: &str = "a test that plants or looks for a file of an older build";

/// The uses of a constant of `state::older_build` outside that module and this guard: the file, how
/// many times it stands there, and why. No message of a command is among them.
fn uses() -> Vec<(&'static str, usize, &'static str)> {
    vec![
        ("crates/state/src/auth/older.rs", 1, FIND),
        ("crates/state/src/backup.rs", 3, ARCH),
        ("crates/state/src/backup/mac_tests.rs", 4, TEST),
        ("crates/state/src/backup/parts.rs", 3, ARCH),
        ("crates/state/src/backup/side_file_tests.rs", 1, TEST),
        ("crates/state/src/backup/takeover_tests.rs", 1, TEST),
        ("crates/state/src/backup/tests.rs", 3, TEST),
        ("crates/state/src/backup/witness_copy_tests.rs", 4, TEST),
        ("crates/state/src/control/node_copy/tests.rs", 1, TEST),
        ("crates/state/src/part_copy/tests/fuzzing.rs", 1, TEST),
        ("crates/state/src/publish/tests/restore.rs", 1, TEST),
        ("crates/state/src/rewrite/store_tests.rs", 2, TEST),
        ("crates/state/src/state_file.rs", 5, FIND),
        ("crates/state/src/state_file/accounts_tests.rs", 1, TEST),
        ("crates/state/src/state_file/ledger_tests.rs", 7, TEST),
        ("crates/state/src/state_file/testing.rs", 1, TEST),
        ("crates/state/src/state_file/tests.rs", 1, TEST),
        ("crates/state/src/witness/start/tests.rs", 3, TEST),
        ("tadoru/src/cli/tests/restore_mac.rs", 3, TEST),
        ("tadoru/src/cli/tests/restore_replace.rs", 1, TEST),
        ("tadoru/src/cli/tests/restore_takeover.rs", 1, TEST),
        ("tadoru/tests/downgrade.rs", 4, TEST),
        ("tadoru/tests/rewrite.rs", 3, TEST),
        ("tadoru/tests/start_order.rs", 1, TEST),
    ]
}

/// The constants that name a file of an older build, as a path of the module.
const CONSTANTS: [&str; 5] = [
    "older_build::AUTH",
    "older_build::CONTROL",
    "older_build::SERIALS",
    "older_build::RECORD_TIMES",
    "older_build::FILES",
];

/// Each `use` statement of `text` that names the module `older_build`: a single, a grouped, a glob
/// or a renamed import, and an alias of the module. Each of them lets a constant stand with no
/// `older_build::` before it, where the count of the uses cannot see it.
fn imports_of_the_module(text: &str) -> Vec<String> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for (at, _) in text.match_indices("use") {
        let before = text[..at].chars().next_back();
        let after = text[at + 3..].chars().next();
        if before.is_some_and(word) || !after.is_some_and(char::is_whitespace) {
            continue;
        }
        let Some(end) = text[at..].find(';') else {
            continue;
        };
        let statement = &text[at..at + end];
        let names = statement.match_indices("older_build").any(|(inside, _)| {
            let left = statement[..inside].chars().next_back();
            let right = statement[inside + "older_build".len()..].chars().next();
            !left.is_some_and(word) && !right.is_some_and(word)
        });
        if names {
            found.push(statement.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    found
}

/// What is wrong with the uses of the constants in `files` given `listed`: an import or an alias of
/// the module, a file that uses a constant more or less often than listed, and a file with no entry
/// that uses one.
fn stale_uses(files: &[(String, String)], listed: &[(&str, usize, &str)]) -> Vec<String> {
    let mut wrong = Vec::new();
    for (file, text) in files {
        if !file.ends_with(".rs")
            || file == "crates/state/src/older_build.rs"
            || file == "crates/state/tests/older_names.rs"
        {
            continue;
        }
        let held: usize = CONSTANTS
            .iter()
            .map(|name| text.matches(name).count())
            .sum();
        for statement in imports_of_the_module(text) {
            wrong.push(format!(
                "{file}: an import or an alias of the module older_build, which must stay the \
                 qualified form older_build::NAME: {statement}"
            ));
        }
        let said = listed
            .iter()
            .find(|(name, _, _)| name == file)
            .map_or(0, |(_, count, _)| *count);
        if held != said {
            wrong.push(format!(
                "{file}: {held} uses of a constant of older_build, and the list says {said}"
            ));
        }
    }
    for (name, _, _) in listed {
        if !files.iter().any(|(file, _)| file == name) {
            wrong.push(format!("{name}: listed, and no such file"));
        }
    }
    wrong
}

/// The variables that point git at a repository. A run under `git rebase -x` has them set.
const REPOSITORY_VARIABLES: [&str; 8] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
];

/// A git command that works in `dir` and nowhere else: the variables that point git at another
/// repository are dropped, so a test of a directory of its own never acts on the real one.
fn git_in(dir: &Path) -> std::process::Command {
    git_in_under(dir, &[])
}

/// `git_in` as run by a parent that has set `inherited`, as `git rebase -x` does for its command.
fn git_in_under(dir: &Path, inherited: &[(&str, &Path)]) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    for (name, value) in inherited {
        command.env(name, value);
    }
    for name in REPOSITORY_VARIABLES {
        command.env_remove(name);
    }
    command.arg("-C").arg(dir);
    command
}

/// The files of the repository that the scan reads: each tracked path under `root`, and each path
/// that `git add -N` made known, with the text of the file. A file that git does not list (an
/// ignored copy, `target`, `node_modules`), a link, a path that does not read as text and the
/// console are left out.
fn files(root: &Path) -> Vec<(String, String)> {
    let output = git_in(root)
        .args(["ls-files", "-z"])
        .output()
        .expect("git runs, as the scan reads the files that git lists");
    assert!(
        output.status.success(),
        "git ls-files: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed = String::from_utf8(output.stdout).expect("git lists the paths in UTF-8");
    let mut found = Vec::new();
    for shown in listed.split('\0').filter(|path| !path.is_empty()) {
        let path = root.join(shown);
        let wanted = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("rs" | "toml" | "sh" | "yml" | "yaml" | "md")
        );
        let is_link = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
        if !wanted || is_link || shown.starts_with("console/") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            found.push((shown.to_owned(), text));
        }
    }
    found.sort();
    found
}

/// What is wrong with `files` given `places`: a text that stands more or less often than listed, and
/// a name that stands outside every listed text.
fn stale(files: &[(String, String)], places: &[Place]) -> Vec<String> {
    let mut wrong = Vec::new();
    for place in places {
        let held = files
            .iter()
            .find(|(file, _)| file == place.file)
            .map_or(0, |(_, text)| text.matches(&place.text).count());
        if held != place.count {
            wrong.push(format!(
                "{}: the text {:?} stands {held} times, and the list says {} ({})",
                place.file, place.text, place.count, place.why
            ));
        }
    }
    for (file, text) in files {
        let mut left = text.clone();
        let mut here: Vec<&Place> = places.iter().filter(|place| place.file == file).collect();
        // The longest text first, so a short text does not cut into a long one.
        here.sort_by_key(|place| std::cmp::Reverse(place.text.len()));
        for place in here {
            left = left.replace(&place.text, "\u{0}");
        }
        for (at, line) in left.lines().enumerate() {
            if FILES.iter().any(|name| line.contains(name)) {
                wrong.push(format!("{file}:{}: {}", at + 1, line.trim()));
            }
        }
    }
    wrong
}

fn repository() -> Vec<(String, String)> {
    files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

fn all_places() -> Vec<Place> {
    places()
}

/// No file names an older file as a place of today. The failure lists each place.
#[test]
fn no_file_names_a_file_of_an_older_build_as_a_place() {
    let files = repository();
    assert!(files.len() > 500, "the scan found {} files", files.len());
    let wrong = stale(&files, &all_places());
    assert!(wrong.is_empty(), "stale places:\n{}", wrong.join("\n"));
}

/// A stale message in a file that has an exception fails: the exception cuts out its own text and
/// nothing else. Break: an exception that exempts its file.
#[test]
fn a_stale_message_in_a_file_with_an_exception_fails() {
    let mut files = repository();
    let held = places();
    let file = held[0].file;
    let (_, text) = files.iter_mut().find(|(name, _)| name == file).unwrap();
    text.push_str(&format!("\n/// The accounts are in `{AUTH}`.\n"));
    let wrong = stale(&files, &held);
    assert!(
        wrong
            .iter()
            .any(|line| line.contains("The accounts are in")),
        "{wrong:?}"
    );
}

/// A stale message in a file that has no exception fails. Break: a scan of a part of the files.
#[test]
fn a_stale_message_in_a_file_with_no_exception_fails() {
    let mut files = repository();
    let held = all_places();
    let (name, text) = files
        .iter_mut()
        .find(|(name, _)| name == "tadoru/src/main.rs")
        .unwrap();
    assert!(held.iter().all(|place| place.file != name));
    text.push_str(&format!("\n// A copy of `{CONTROL}` holds verifiers.\n"));
    let wrong = stale(&files, &held);
    assert!(
        wrong.iter().any(|line| line.contains("holds verifiers")),
        "{wrong:?}"
    );
}

/// One more copy of an excepted text fails on its count, and so does an exception whose text is
/// gone. Break: a count that is not held, or an exception with no count.
#[test]
fn an_excepted_text_that_repeats_or_is_gone_fails() {
    let mut files = repository();
    let held = places();
    let one = held
        .iter()
        .find(|place| place.file == "crates/state/src/state_file/ledger.rs")
        .unwrap();
    let (_, text) = files.iter_mut().find(|(name, _)| name == one.file).unwrap();
    text.push_str(&format!("\n{}\n", one.text));
    let wrong = stale(&files, &held);
    assert!(
        wrong.iter().any(|line| line.contains("stands 2 times")),
        "{wrong:?}"
    );

    let gone = [Place {
        file: "tadoru/src/main.rs",
        text: format!("`{SERIALS}` is gone"),
        count: 1,
        why: "a test",
    }];
    let wrong = stale(&repository(), &gone);
    assert!(
        wrong.iter().any(|line| line.contains("stands 0 times")),
        "{wrong:?}"
    );
}

/// The archive entries stay: each constant of an entry still holds the name of a current entry, and
/// the four names of the older files are the four that the state file replaced. Break: an entry
/// renamed to satisfy the scan.
#[test]
fn the_entries_of_an_archive_keep_their_names() {
    assert_eq!(state::state_file::ACCOUNTS_ENTRY_NAME, AUTH);
    assert_eq!(state::state_file::LEDGER_ENTRY_NAME, CONTROL);
    assert_eq!(state::state_file::WITNESS_ENTRY_NAME, SERIALS);
    assert_eq!(FILES, [AUTH, CONTROL, SERIALS, RECORD_TIMES]);
}

/// The uses of the constants are the listed ones. The failure lists each file.
#[test]
fn no_message_takes_a_name_of_an_older_file_from_a_constant() {
    let wrong = stale_uses(&repository(), &uses());
    assert!(wrong.is_empty(), "stale uses:\n{}", wrong.join("\n"));
}

/// A new use of a constant in a message of a command fails, and so does a use that is gone from a
/// file that lists it. Break: a scan that counts only the literals.
#[test]
fn a_new_use_of_a_constant_fails() {
    let mut files = repository();
    let held = uses();
    let (name, text) = files
        .iter_mut()
        .find(|(name, _)| name == "tadoru/src/cli/restore.rs")
        .unwrap();
    assert!(held.iter().all(|(file, _, _)| file != name));
    text.push_str("\nfn said() { let _ = state::older_build::AUTH; }\n");
    let wrong = stale_uses(&files, &held);
    assert!(
        wrong.iter().any(|line| line.contains("restore.rs")),
        "{wrong:?}"
    );

    let mut files = repository();
    let (_, text) = files
        .iter_mut()
        .find(|(name, _)| name == "crates/state/src/state_file.rs")
        .unwrap();
    *text = text.replace("older_build::AUTH", "older_build_gone");
    let wrong = stale_uses(&files, &held);
    assert!(
        wrong.iter().any(|line| line.contains("state_file.rs")),
        "{wrong:?}"
    );
}

/// An import of the constants that drops the `older_build::` before a use fails: a single or grouped
/// import, a glob, and an alias of the module. Break: a scan that counts only the qualified form.
#[test]
fn an_import_or_an_alias_of_the_module_fails() {
    let held = uses();
    for planted in [
        "use state::older_build::{AUTH};\nfn said() { let _ = AUTH; }\n",
        "use state::older_build::AUTH;\nfn said() { let _ = AUTH; }\n",
        "use state::older_build::*;\nfn said() { let _ = AUTH; }\n",
        "use state::older_build as old;\nfn said() { let _ = old::AUTH; }\n",
        "use state::{older_build, STATE_FILE};\n",
    ] {
        let mut files = repository();
        let (_, text) = files
            .iter_mut()
            .find(|(name, _)| name == "tadoru/src/cli/restore.rs")
            .unwrap();
        text.push('\n');
        text.push_str(planted);
        let wrong = stale_uses(&files, &held);
        assert!(
            wrong
                .iter()
                .any(|line| line.contains("restore.rs") && line.contains("an import or an alias")),
            "{planted}: {wrong:?}"
        );
    }
}

/// The scan lists a tracked file and leaves out an ignored one, though each holds an older name.
/// Break: a walk of the disk, which reads a stale ignored copy.
#[test]
fn the_scan_reads_the_tracked_files_and_not_the_ignored_ones() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let status = git_in(dir.path()).args(args).status().unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), "ignored.md\n").unwrap();
    let text = format!("the accounts are in `{AUTH}`\n");
    std::fs::write(dir.path().join("tracked.md"), &text).unwrap();
    std::fs::write(dir.path().join("ignored.md"), &text).unwrap();
    git(&["add", ".gitignore", "tracked.md"]);
    let listed: Vec<String> = files(dir.path())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert!(listed.contains(&"tracked.md".to_owned()), "{listed:?}");
    assert!(!listed.contains(&"ignored.md".to_owned()), "{listed:?}");
}

/// With the variables of `git rebase -x` set to a scratch repository, the git of a directory of its
/// own still acts on that directory: the scratch repository and its config stay as they were.
/// Break: a git command that keeps `GIT_DIR`, which then writes into the scratch repository.
#[test]
fn a_git_of_a_directory_of_its_own_ignores_the_variables_of_another_repository() {
    let scratch = tempfile::tempdir().unwrap();
    let bare = scratch.path().join("scratch.git");
    let made = std::process::Command::new("git")
        .args(["init", "-q", "--bare"])
        .arg(&bare)
        .env_remove("GIT_DIR")
        .status()
        .unwrap();
    assert!(made.success());
    let config_before = std::fs::read(bare.join("config")).unwrap();
    let before = tree(&bare);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.md"), "text\n").unwrap();
    let index = bare.join("index");
    let inherited = [
        ("GIT_DIR", bare.as_path()),
        ("GIT_WORK_TREE", scratch.path()),
        ("GIT_INDEX_FILE", index.as_path()),
    ];
    for args in [&["init", "-q"][..], &["add", "a.md"][..]] {
        let status = git_in_under(dir.path(), &inherited)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    assert!(
        dir.path().join(".git").is_dir(),
        "the repository is in the directory"
    );
    assert_eq!(std::fs::read(bare.join("config")).unwrap(), config_before);
    assert_eq!(tree(&bare), before, "the scratch repository is untouched");
}

/// Each path under `dir` with the size of its file, in order.
fn tree(dir: &Path) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            }
            let shown = entry
                .path()
                .strip_prefix(dir)
                .unwrap()
                .display()
                .to_string();
            found.push((shown, if meta.is_dir() { 0 } else { meta.len() }));
        }
    }
    found.sort();
    found
}
