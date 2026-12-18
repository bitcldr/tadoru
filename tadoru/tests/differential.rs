//! What the differential test against BIND in `tools/differential/` must be true of.
//!
//! The test itself needs BIND in a container, so it runs by hand and from a workflow that runs by
//! hand, not here. What this file holds is the fixture, so the day somebody runs it, it runs:
//!
//! - Every configuration file and every zone directory validates, one at a time, as
//!   `tadoru config validate` reads it.
//! - The zones read as one set, which is where the checks across zones run.
//! - Every zone directory declares its name on the line that `run.sh` reads to write `named.conf`.
//! - Every question names a name and a type that this server reads.
//! - `run.sh` finds the zones with an ANAME, which BIND cannot serve, by the same line rule that
//!   finds them here, and the zone reader agrees with it.
//! - Every zone lets 127.0.0.1 transfer it, for `run.sh --secondary`, with a rule that the control
//!   of that run can drop, and the zone that the control names is one that BIND must load.
//! - The zone that notifies BIND in `run.sh --secondary` is one that BIND loads, names no notify
//!   list of its own or of `server.toml`, so the control of the NOTIFY has none, and holds the SOA
//!   record whose REFRESH `run.sh` rewrites.
//!
//! See `tools/differential/README.md`.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

use dns_proto::{Name, RecordType};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// `tools/differential/` in the workspace root.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("tools/differential")
}

/// The zone directories, sorted, so a failure names the same one every run.
fn zone_directories() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(fixture().join("zones"))
        .expect("tools/differential/zones is there")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    found.sort();
    assert!(!found.is_empty(), "tools/differential/zones holds no zone");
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

/// The zone read as `zone` reads it, with the name its `zone.toml` declares.
fn read_zone(directory: &std::path::Path) -> zone::Zone {
    let id = directory
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a directory name");
    let text = std::fs::read_to_string(directory.join("records.zone")).expect("a records.zone");
    zone::Zone::read(
        zone::ZoneId::new(id).expect("an id"),
        Name::from_text(&declared_name(directory)).expect("a name"),
        &text,
    )
    .unwrap_or_else(|error| panic!("{id}: {error}"))
}

/// The pattern by which `run.sh` finds a records file with an ANAME: the one of the line
/// `grep -Eiq '...' "$1"` in its function `holds_aname`. The tests run this pattern, not a copy of
/// it, so a change to the script is a change to what they hold.
fn aname_pattern() -> String {
    let script = std::fs::read_to_string(fixture().join("run.sh")).expect("run.sh");
    let body = script
        .split_once("holds_aname() {\n")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(body, _)| body)
        .expect("run.sh has a function holds_aname() { ... }");
    let lines: Vec<&str> = body.lines().map(str::trim).collect();
    let [line] = lines.as_slice() else {
        panic!("holds_aname in run.sh is not the one line of grep that this test reads: {body}");
    };
    line.strip_prefix("grep -Eiq '")
        .and_then(|rest| rest.strip_suffix("' \"$1\""))
        .filter(|pattern| !pattern.contains('\''))
        .unwrap_or_else(|| panic!("holds_aname in run.sh is not grep -Eiq '...' \"$1\": {line}"))
        .to_string()
}

/// Whether `run.sh` takes a records file of this text for one with an ANAME: the answer of
/// `grep -Eiq` with its pattern.
fn holds_aname_by_line(pattern: &str, text: &str) -> bool {
    use std::io::Write;
    let mut grep = Command::new("grep")
        .arg("-Eiq")
        .arg(pattern)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("grep runs");
    grep.stdin
        .take()
        .expect("the input of grep")
        .write_all(text.as_bytes())
        .expect("grep reads the text");
    match grep.wait().expect("grep ends").code() {
        Some(0) => true,
        Some(1) => false,
        code => panic!("grep -Eiq '{pattern}' ended with {code:?}"),
    }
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
        .map(|directory| read_zone(directory))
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

/// Every question of `run.sh --local-root` reads as `compare.py` reads it: an absolute name, a type
/// this server knows, and the options `do` and `tcp` both, so each reply is the whole reply of a
/// query with DO set. The list holds each row that the run compares: `. NS`, `. RRSIG`, `. SOA`, a
/// TLD with a DS set, one without, and a TLD that does not exist.
#[test]
fn every_question_of_the_local_root_is_absolute_with_do_and_tcp() {
    let path = fixture().join("local-root").join("questions.txt");
    let text = std::fs::read_to_string(&path).expect("local-root/questions.txt");
    let mut asked = Vec::new();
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
        assert_eq!(
            words.get(2..),
            Some(&["do", "tcp"][..]),
            "line {at}: a name, a type, then `do tcp`"
        );
        assert!(
            words[0].ends_with('.') && Name::from_text(words[0]).is_some(),
            "line {at}: {} is not an absolute name",
            words[0]
        );
        assert!(
            RecordType::parse(words[1]).is_some(),
            "line {at}: {} is not a type",
            words[1]
        );
        asked.push(format!("{} {}", words[0], words[1]));
    }
    for row in [
        ". NS",
        ". RRSIG",
        ". SOA",
        "com. DS",
        "net. DS",
        "no-such-tld. A",
    ] {
        assert!(
            asked.iter().any(|question| question == row),
            "{row} is not asked"
        );
    }
}

/// `run.sh` leaves a zone with an ANAME out of `named.conf` as a primary, and checks the refusal of
/// its transfer as a secondary. `compare.py` leaves its names out of the comparison. `run.sh` finds
/// such a zone by a line of its records file, so its pattern must find each zone that the reader
/// finds an ANAME in, and no other. A pattern that also took a comment or a TXT record that names
/// ANAME would drop a zone from the test without a word. The fixture holds one such zone, so
/// `--secondary` has a refusal to check, and others, so BIND has zones to serve.
#[test]
fn run_sh_finds_each_zone_with_an_aname() {
    let pattern = aname_pattern();
    let mut with = 0;
    let mut without = 0;
    for directory in zone_directories() {
        let text = std::fs::read_to_string(directory.join("records.zone")).expect("a records.zone");
        let read = !read_zone(&directory).anames().is_empty();
        assert_eq!(
            holds_aname_by_line(&pattern, &text),
            read,
            "{}: run.sh and the zone reader disagree on whether it holds an ANAME",
            directory.display()
        );
        if read {
            with += 1;
        } else {
            without += 1;
        }
    }
    assert!(with > 0, "no zone of the fixture holds an ANAME");
    assert!(without > 0, "every zone of the fixture holds an ANAME");
}

/// The pattern of `run.sh` against the forms it must tell apart: an ANAME in a comment, after a
/// comment mark, or as part of a name is not one.
#[test]
fn the_line_rule_of_an_aname() {
    let pattern = aname_pattern();
    let holds = |text: &str| holds_aname_by_line(&pattern, text);
    assert!(holds("@ IN ANAME www\n"));
    assert!(holds("@\tIN\taname\twww.example.\n"));
    assert!(!holds("; @ IN ANAME www\n"));
    assert!(!holds("@ IN TXT \"x\" ; ANAME www\n"));
    assert!(!holds("aname IN A 192.0.2.1\n"));
    assert!(!holds("@ IN CNAME aname.example.\n"));
}

/// `run.sh --secondary` has BIND transfer each zone from 127.0.0.1, so each zone names it in a
/// rule. The control deletes the zone's lines from its first `[[transfer.allow]]` to the end, so
/// that block comes after every other key, and nothing else of the zone or of `server.toml` names
/// a transfer. The zone that the control names exists, and holds no ANAME, so it is a zone that
/// BIND must load in the run without the control.
#[test]
fn every_zone_lets_loopback_transfer_it_in_a_rule_the_control_can_drop() {
    let uncommented = |text: &str| -> String {
        text.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let server =
        std::fs::read_to_string(fixture().join("config/server.toml")).expect("a server.toml");
    assert!(
        !uncommented(&server).contains("transfer"),
        "server.toml names a transfer rule, which the control does not drop"
    );
    for directory in zone_directories() {
        let text = std::fs::read_to_string(directory.join("zone.toml")).expect("a zone.toml");
        let (before, rule) = text
            .split_once("\n[[transfer.allow]]\n")
            .unwrap_or_else(|| panic!("{}: no [[transfer.allow]] block", directory.display()));
        assert!(
            !uncommented(before).contains("transfer"),
            "{}: a transfer key before the block, which the control would leave",
            directory.display()
        );
        assert_eq!(
            uncommented(rule).trim(),
            "from = [\"127.0.0.1\"]",
            "{}: the rule is not the one rule for 127.0.0.1 alone",
            directory.display()
        );
    }

    let script = std::fs::read_to_string(fixture().join("run.sh")).expect("run.sh");
    let dropped = script
        .lines()
        .find_map(|line| line.strip_prefix("DROPPED=\"")?.strip_suffix('"'))
        .expect("run.sh names the zone of the control in DROPPED=\"...\"");
    let directory = fixture().join("zones").join(dropped);
    assert!(
        directory.is_dir(),
        "the zone {dropped} of the control is not in the fixture"
    );
    assert!(
        read_zone(&directory).anames().is_empty(),
        "the zone {dropped} of the control holds an ANAME, so BIND would not load it anyway"
    );
}

/// `run.sh --secondary` gives the zone of `NOTIFIED="..."` a REFRESH of a day and a notify list,
/// and `--notify-control` gives it none. So the fixture names no `notify` anywhere, and no
/// `outbound_addresses`, which the run sets to 127.0.0.1: else the control would notify after all,
/// or the run would refuse to start. The zone holds no ANAME, so BIND loads it. Its SOA record is
/// the one line `@ IN SOA mname rname ( serial refresh ...` that the `sed` of `run.sh` rewrites.
#[test]
fn the_zone_that_notifies_bind_has_no_list_and_the_soa_that_run_sh_rewrites() {
    let uncommented = |text: &str| -> String {
        text.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for file in ["config/server.toml", "config/node.toml"] {
        let text = std::fs::read_to_string(fixture().join(file)).expect("a config file");
        assert!(
            !uncommented(&text).contains("notify"),
            "{file} names a notify list, which --notify-control would keep"
        );
        assert!(
            !uncommented(&text).contains("outbound_addresses"),
            "{file} names outbound_addresses, which run.sh sets itself"
        );
    }
    for directory in zone_directories() {
        let text = std::fs::read_to_string(directory.join("zone.toml")).expect("a zone.toml");
        assert!(
            !uncommented(&text).contains("notify"),
            "{}: a notify list, which --notify-control would keep",
            directory.display()
        );
    }

    let script = std::fs::read_to_string(fixture().join("run.sh")).expect("run.sh");
    let notified = script
        .lines()
        .find_map(|line| line.strip_prefix("NOTIFIED=\"")?.strip_suffix('"'))
        .expect("run.sh names the zone of the NOTIFY in NOTIFIED=\"...\"");
    let directory = fixture().join("zones").join(notified);
    assert!(
        directory.is_dir(),
        "the zone {notified} of the NOTIFY is not in the fixture"
    );
    assert!(
        read_zone(&directory).anames().is_empty(),
        "the zone {notified} of the NOTIFY holds an ANAME, so BIND would not load it"
    );
    let records = std::fs::read_to_string(directory.join("records.zone")).expect("a records.zone");
    let rewritten: Vec<&str> = records
        .lines()
        .filter(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            matches!(
                words.as_slice(),
                ["@", "IN", "SOA", _, _, "(", serial, refresh, ..]
                    if serial.parse::<u32>().is_ok() && refresh.parse::<u32>().is_ok()
            )
        })
        .collect();
    assert_eq!(
        rewritten.len(),
        1,
        "{notified}: not one SOA line in the form that run.sh rewrites: {rewritten:?}"
    );
}

/// The workspace root, two levels above this crate's own directory of tests.
fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .to_path_buf()
}

/// `--help` of the two scripts that an operator starts exits 0 and prints its own header.
#[test]
fn each_script_prints_its_help() {
    for (script, header) in [
        (
            "tools/differential/run.sh",
            "Compare the answers of this server with those of BIND",
        ),
        ("tools/bench/run.sh", "Usage: run.sh serve"),
    ] {
        let output = Command::new("bash")
            .arg(workspace().join(script))
            .arg("--help")
            .output()
            .expect("bash runs");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{script} --help exits with {:?}",
            output.status
        );
        assert!(
            said.contains(header),
            "{script} --help does not print {header:?}:\n{said}"
        );
    }
}

/// A script of `tools/` finds the top of the repository from its own folder with a `repo=` line.
/// The directory that line names must hold the workspace `Cargo.toml`, so a folder that moves one
/// level fails here rather than on the night that runs the script.
#[test]
fn each_script_of_tools_finds_the_workspace_root() {
    let mut seen = 0;
    for folder in std::fs::read_dir(workspace().join("tools")).expect("tools/") {
        let folder = folder.expect("an entry").path();
        if !folder.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(&folder).expect("a folder of tools/") {
            let file = file.expect("an entry").path();
            if file.extension().is_none_or(|ext| ext != "sh") {
                continue;
            }
            let text = std::fs::read_to_string(&file).expect("a script");
            let Some(line) = text.lines().find(|line| line.starts_with("repo=")) else {
                continue;
            };
            let relative = line
                .split("\"$here/")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_else(|| panic!("{}: the repo= line has no $here path", file.display()));
            let manifest = std::fs::read_to_string(folder.join(relative).join("Cargo.toml"))
                .unwrap_or_else(|_| panic!("{}: {relative} holds no Cargo.toml", file.display()));
            assert!(
                manifest.contains("[workspace]"),
                "{}: {relative} is not the workspace root",
                file.display()
            );
            seen += 1;
        }
    }
    assert!(seen >= 6, "found only {seen} scripts with a repo= line");
}
