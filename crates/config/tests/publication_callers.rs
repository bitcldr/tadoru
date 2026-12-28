//! Each place that publishes a set of zones or moves the pointer. A name that was served signed must
//! never get an unsigned answer, so each of these places has a gate for the signed names. A new place
//! fails this test: give it such a gate, and then add it to the table with the gate that it has.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A set that is made from the one that serves, with each stop and each withheld name of it.
const FROM_THE_SERVED: &str = "it keeps each stop and each withheld name of the served set";
const TABLES: &str = "the two tables of the guard, and the holds of an adoption";
const DECIDED: &str = "a decision, whose set the tables judged";
const START: &str = "the holds of the start, and the stop of each name with no signed zone";

/// Each file with how many such places it has, and the gate of them.
const PLACES: [(&str, usize, &str); 17] = [
    ("crates/config/src/command.rs", 2, TABLES),
    ("crates/config/src/command/copies.rs", 1, FROM_THE_SERVED),
    (
        "crates/config/src/command/journal/record_submit/settle.rs",
        1,
        FROM_THE_SERVED,
    ),
    ("crates/config/src/command/journal/updates.rs", 2, START),
    ("crates/config/src/command/serving.rs", 1, TABLES),
    (
        "crates/config/src/command/signing/generation.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/signing/keys/serve.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/signing/leave_held.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/signing/on.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/signing/release.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/signing/renew.rs",
        1,
        FROM_THE_SERVED,
    ),
    ("crates/config/src/command/signing/walk.rs", 1, DECIDED),
    (
        "crates/config/src/command/witness/serial_move.rs",
        3,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/witness/writer.rs",
        1,
        FROM_THE_SERVED,
    ),
    (
        "crates/config/src/command/zone_files/freeze.rs",
        1,
        FROM_THE_SERVED,
    ),
    ("crates/settings/src/live.rs", 1, "the publication itself"),
    ("tadoru/src/main.rs", 1, START),
];

/// Each use of [`Adopt`](config::Payload::Adopt) in the judgment, which passes over the guard.
const ADOPTIONS: usize = 6;

const CALLS: [&str; 5] = [
    "live.publish(",
    "self.publish_after(",
    ".publish_after(",
    ".publish_zones(",
    "generations.activate(",
];

/// The code of `text` before its tests, with no comment.
fn code(text: &str) -> String {
    let line = |line: &&str| !line.trim_start().starts_with("//");
    let mut lines: Vec<&str> = text.lines().filter(line).collect();
    let is_inline = |line: &&str| line.starts_with("mod ") && line.ends_with('{');
    // The tests of a file stand at its end. A module of tests in a file of its own can stand first.
    let tests = lines.iter().enumerate().position(|(at, line)| {
        let mut next = lines[at + 1..]
            .iter()
            .filter(|next| !next.starts_with("#["));
        *line == "#[cfg(test)]" && next.next().is_some_and(is_inline)
    });
    lines.truncate(tests.unwrap_or(lines.len()));
    // A call can stand on the line after its receiver.
    let joined = lines.join("\n");
    let parts: Vec<&str> = joined.split_whitespace().collect();
    parts.join(" ").replace(" .", ".")
}

fn is_test(path: &Path) -> bool {
    let text = path.to_str().unwrap();
    [
        "/tests/",
        "tests.rs",
        "_tests",
        "/hooks",
        "/fixture",
        "/owed/writers.rs",
    ]
    .iter()
    .any(|part| text.contains(part))
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|end| end == "rs") && !is_test(&path) {
            found.push(path);
        }
    }
}

/// Break: a new call of a publication, or one that is gone and stays in the table.
#[test]
fn each_publication_has_a_gate_for_the_signed_names() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let mut files = Vec::new();
    for part in ["config", "settings", "tasks", "front", "api"] {
        sources(&root.join("crates").join(part).join("src"), &mut files);
    }
    sources(&root.join("tadoru/src"), &mut files);
    let mut found = BTreeMap::new();
    for file in files {
        let text = code(&std::fs::read_to_string(&file).unwrap());
        let count = |call: &str| text.matches(call).count();
        // The second word is a part of the third one.
        let calls: usize = CALLS.iter().map(|call| count(call)).sum::<usize>() - count(CALLS[1]);
        if calls > 0 {
            let name = file
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            found.insert(name, calls);
        }
    }
    let table: BTreeMap<String, usize> = PLACES
        .iter()
        .map(|(file, count, _)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(found, table);
    let judge = root.join("crates/config/src/command/judge.rs");
    let judge = code(&std::fs::read_to_string(judge).unwrap());
    assert_eq!(judge.matches("Payload::Adopt").count(), ADOPTIONS);
}
