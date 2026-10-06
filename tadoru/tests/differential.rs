//! What the differential test against BIND in `differential/` must be true of.
//!
//! The test itself needs BIND in a container, so it runs by hand and from a workflow that runs by
//! hand, not here. What this file holds is the fixture, so the day somebody runs it, it runs:
//!
//! - Every configuration file and every zone directory validates, one at a time, as
//!   `tadoru config validate` reads it.
//! - The zones read as one set, which is where the checks across zones run.
//! - Every zone directory declares its name on the line that `run.sh` reads to write `named.conf`.
//! - Every question names a name and a type that this server reads.
//!
//! See `differential/README.md`.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

use dns_proto::{Name, RecordType};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// `differential/` in the workspace root.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("differential")
}

/// The zone directories, sorted, so a failure names the same one every run.
fn zone_directories() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(fixture().join("zones"))
        .expect("differential/zones is there")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    found.sort();
    assert!(!found.is_empty(), "differential/zones holds no zone");
    found
}

/// The name a `zone.toml` declares, read the way `run.sh` reads it: one line, `name = "..."`.
fn declared_name(directory: &std::path::Path) -> String {
    let text = std::fs::read_to_string(directory.join("zone.toml")).expect("a zone.toml");
    text.lines()
        .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
        .map(str::to_string)
        .unwrap_or_else(|| {
            panic!(
                "{} has no line `name = \"...\"`, which run.sh reads",
                directory.display()
            )
        })
}

#[test]
fn every_fixture_file_and_zone_validates() {
    let mut paths: Vec<PathBuf> = ["node.toml", "server.toml", "blocking.toml", "clients.toml"]
        .iter()
        .map(|name| fixture().join("config").join(name))
        .collect();
    paths.extend(zone_directories());
    for path in paths {
        let output = Command::new(BINARY)
            .arg("config")
            .arg("validate")
            .arg(&path)
            .output()
            .expect("the binary runs");
        assert!(
            output.status.success(),
            "{} is refused:\n{}{}",
            path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The zones as one set. A DNAME owner above the apex of another zone, or a chain of aliases
/// across zones, is refused here and not in either zone alone.
#[test]
fn the_zones_read_as_one_set() {
    let zones: Vec<zone::Zone> = zone_directories()
        .iter()
        .map(|directory| {
            let id = directory
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a directory name");
            let text =
                std::fs::read_to_string(directory.join("records.zone")).expect("a records.zone");
            zone::Zone::read(
                zone::ZoneId::new(id).expect("an id"),
                Name::from_text(&declared_name(directory)).expect("a name"),
                &text,
            )
            .unwrap_or_else(|error| panic!("{id}: {error}"))
        })
        .collect();
    zone::Zones::new(zones, zone::Served::Upstream).expect("the zones of the fixture as one set");
}

/// Every question reads as `compare.py` reads it: a name relative to `example.test` unless it ends
/// with a dot, a type this server knows, and the options `rd` and `noedns`.
#[test]
fn every_question_names_a_name_and_a_type() {
    let text = std::fs::read_to_string(fixture().join("questions.txt")).expect("questions.txt");
    let mut asked = 0;
    for (number, line) in text.lines().enumerate() {
        let words: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        if words.is_empty() {
            continue;
        }
        let at = number + 1;
        assert!(
            words.len() >= 2
                && words
                    .iter()
                    .skip(2)
                    .all(|word| matches!(*word, "rd" | "noedns")),
            "line {at}: a name, a type, and the options `rd` and `noedns`"
        );
        let name = match words[0] {
            "@" => String::from("example.test."),
            name if name.ends_with('.') => name.to_string(),
            name => format!("{name}.example.test."),
        };
        assert!(
            Name::from_text(&name).is_some(),
            "line {at}: {name} is not a name"
        );
        assert!(
            RecordType::parse(words[1]).is_some(),
            "line {at}: {} is not a type",
            words[1]
        );
        asked += 1;
    }
    assert!(asked > 0, "questions.txt asks nothing");
}
