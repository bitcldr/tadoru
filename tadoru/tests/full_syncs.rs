//! Each sync of a file or a directory reaches the storage: code calls `file_io::sync`, or
//! `File::sync_all` and `File::sync_data` of `std`, and never the plain `fsync`. On macOS the plain
//! call leaves the data in the cache of the disk, where a power cut can lose a change that the
//! server told as saved. No test on Linux can see that, so this one reads the sources.
//!
//! It reads each Rust file of the crates, the binary and `xtask`, tests and benches too, but no
//! fuzz workspace. It looks at identifiers and not at paths, so a call by an alias, by `r#fsync` or
//! as the name of a function that another function takes is found where the name stands.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;

#[path = "hook_gates/lexer.rs"]
mod lexer;

use lexer::{Kind, collect, lex};

/// The one file that makes the plain calls.
const SHARED: &str = "crates/file-io/src/sync.rs";

/// The calls that sync, as `rustix` and `libc` name them.
const SYNCS: [&str; 8] = [
    "fsync",
    "fdatasync",
    "fcntl_fullfsync",
    "fcntl_barrierfsync",
    "F_FULLFSYNC",
    "F_BARRIERFSYNC",
    "syncfs",
    "sync_file_range",
];

/// Each use outside [`SHARED`] that may stay: the file, the call, how many times, and why.
const ALLOWED: [(&str, &str, usize, &str); 1] = [(
    "crates/query-log/src/durable.rs",
    "syncfs",
    1,
    "the sync of a whole file system, which Linux alone has, in a function that no other system \
     builds",
)];

/// The names of [`SYNCS`] that the code of `source` holds, each with its line. A comment and a
/// string are not code.
fn syncs(source: &str) -> Vec<(usize, &'static str)> {
    let (flat, kinds) = lex(source);
    let bytes = flat.as_bytes();
    let part = |at: usize| {
        kinds.get(at) == Some(&Kind::Code)
            && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_' || bytes[at] >= 0x80)
    };
    let (mut found, mut line, mut from) = (Vec::new(), 1, 0);
    while from < bytes.len() {
        let mut to = from;
        while part(to) {
            to += 1;
        }
        if let Some(name) = SYNCS
            .iter()
            .find(|name| name.as_bytes() == &bytes[from..to])
        {
            found.push((line, *name));
        }
        if bytes.get(to) == Some(&b'\n') {
            line += 1;
        }
        from = to + 1;
    }
    found
}

/// What is wrong in `files`, each a path under the repository with its text, by the list `allowed`.
fn faults(files: &[(String, String)], allowed: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut used = vec![0; allowed.len()];
    for (shown, source) in files.iter().filter(|(shown, _)| shown != SHARED) {
        for (line, name) in syncs(source) {
            let entry = allowed
                .iter()
                .position(|(file, call, ..)| file == shown && *call == name);
            match entry {
                Some(at) => used[at] += 1,
                None => faults.push(format!(
                    "{shown}:{line} names {name}: call file_io::sync, or File::sync_all"
                )),
            }
        }
    }
    for ((file, call, count, _), used) in allowed.iter().zip(used) {
        if used != *count {
            faults.push(format!(
                "{file} names {call} {used} times, and the list says {count}"
            ));
        }
    }
    faults
}

/// What is wrong in the text of [`SHARED`]: its branch for Apple makes the full sync, and each
/// plain call stands right after the `cfg` that leaves Apple out. The line right before the call has
/// to be that `cfg`, so a comment or a blank line between the two is a fault too. Only a Mac runs
/// that branch.
fn shared_faults(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let gates = [
        ("fcntl_fullfsync", "#[cfg(target_vendor = \"apple\")]"),
        ("fsync", "#[cfg(not(target_vendor = \"apple\"))]"),
        (
            "fdatasync",
            "#[cfg(any(target_os = \"linux\", target_os = \"android\"))]",
        ),
    ];
    let found = syncs(source);
    let mut faults = Vec::new();
    for (line, name) in &found {
        let before = line.checked_sub(2).and_then(|at| lines.get(at)).copied();
        if before.is_none_or(|before| !gates.contains(&(*name, before))) {
            faults.push(format!("{SHARED}:{line} names {name} under {before:?}"));
        }
    }
    for (name, _) in gates {
        let count = found.iter().filter(|(_, one)| *one == name).count();
        if count != 1 {
            faults.push(format!("{SHARED} names {name} {count} times"));
        }
    }
    faults
}

/// The Rust files of the repository, each as its path and its text.
fn files() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut paths = Vec::new();
    for tree in ["crates", "tadoru", "xtask"] {
        collect(&root.join(tree), &mut paths);
    }
    paths
        .into_iter()
        .map(|path| {
            let shown = path.strip_prefix(&root).expect("a path of the repository");
            (
                shown.to_string_lossy().into_owned(),
                fs::read_to_string(&path).expect("a Rust file reads"),
            )
        })
        .collect()
}

/// Breaks: a plain call in a crate; the same by an alias; the plain call in the branch for Apple.
#[test]
fn each_sync_reaches_the_storage() {
    let files = files();
    let shared = files.iter().find(|(shown, _)| shown == SHARED);
    let (_, shared) = shared.expect("the scan found the shared file");
    assert!(files.len() > 100, "found {} files", files.len());
    let mut found = faults(&files, &ALLOWED);
    found.extend(shared_faults(shared));
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn each_form_of_a_plain_sync_is_found() {
    for source in [
        "fn f() { rustix::fs::fsync(&fd); }",
        "use rustix::fs::fsync as flush;",
        "use rustix::fs::fsync/**/as flush;",
        "use rustix::fs::fsync/* a *//* b */as flush;",
        "use rustix::fs::{fdatasync, openat};",
        "fn f() { open().and_then(rustix::fs::fsync); }",
        "fn f() { fs::r#fsync(fd); }",
        "fn f() { libc::fcntl(fd, libc::F_FULLFSYNC); }",
        "fn f() { /* a word */ rustix::fs::fcntl_fullfsync(fd); }",
        "fn f() { log(\"text\");\n rustix::fs::fsync(fd); }",
    ] {
        let file = (String::from("crates/a/src/b.rs"), source.to_owned());
        assert_eq!(faults(&[file], &[]).len(), 1, "{source}");
    }
}

#[test]
fn what_is_no_plain_sync_passes() {
    let source = "// fsync\n/* fsync */ fn f() { file.sync_all(); file_io::sync::full(&fd); \
                  a_failed_fsync(\"fsync\", r#\"fsync\"#); }";
    let file = (String::from("crates/a/src/b.rs"), source.to_owned());
    assert_eq!(faults(&[file], &[]), Vec::<String>::new());
}

/// An entry of the list lets through its own count alone, so it does not outlive its use.
#[test]
fn an_entry_of_the_list_holds_its_count() {
    let list = [("crates/a/src/b.rs", "syncfs", 1, "a test")];
    let file = |source: &str| [(String::from("crates/a/src/b.rs"), source.to_owned())];
    assert!(faults(&file("fn f() { syncfs(fd); }"), &list).is_empty());
    for source in ["fn f() {}", "fn f() { syncfs(a); syncfs(b); }"] {
        assert_eq!(faults(&file(source), &list).len(), 1, "{source}");
    }
}

/// The rule of the shared file finds a branch for Apple that makes the plain call.
#[test]
fn a_plain_sync_in_the_branch_for_apple_is_found() {
    let good = "#[cfg(target_vendor = \"apple\")]\nfcntl_fullfsync(d);\n\
                #[cfg(not(target_vendor = \"apple\"))]\nfsync(d);\n\
                #[cfg(any(target_os = \"linux\", target_os = \"android\"))]\nfdatasync(d);\n";
    assert_eq!(shared_faults(good), Vec::<String>::new());
    let plain = good.replace("fcntl_fullfsync", "fsync");
    let ungated = good.replace("#[cfg(not(target_vendor = \"apple\"))]\n", "");
    for source in [plain, ungated] {
        assert!(!shared_faults(&source).is_empty(), "{source}");
    }
}
