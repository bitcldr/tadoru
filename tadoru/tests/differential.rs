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
//! - The names, the known differences and the root keys of the runs against Unbound read, and the
//!   comparison of those runs fails for each kind of difference, over saved answers.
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

/// `run.sh --xot` is parsed, read from `xot.sh`, written up in the README and run by the workflow,
/// and its helper files are whole: `xot.sh` is valid shell, and a failed case of it exits with
/// status 1, never the 2 of a run that could not start.
#[test]
fn the_xot_form_is_wired_and_its_files_read() {
    let tools = workspace().join("tools/differential");
    let run = std::fs::read_to_string(tools.join("run.sh")).expect("run.sh");
    assert!(
        run.contains("--xot) form \"$1\"; XOT=1; shift ;;"),
        "run.sh does not parse --xot as a form"
    );
    assert!(
        run.contains(". \"$here/xot.sh\"") && run.contains("xot_run"),
        "run.sh does not read xot.sh and call xot_run"
    );
    let script = std::fs::read_to_string(tools.join("xot.sh")).expect("xot.sh");
    let fail = script
        .split("\nfail() {")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("xot.sh defines fail()");
    assert!(
        fail.contains("exit 1") && !fail.contains("die "),
        "fail() of xot.sh does not exit with status 1: {fail}"
    );
    let readme = std::fs::read_to_string(tools.join("README.md")).expect("README.md");
    assert!(
        readme.contains("run.sh --xot"),
        "the README does not name --xot"
    );
    let workflow = std::fs::read_to_string(workspace().join(".github/workflows/scheduled.yml"))
        .expect("scheduled.yml");
    assert!(
        workflow.contains("run: ./tools/differential/run.sh --xot"),
        "scheduled.yml does not run --xot"
    );
    let checked = Command::new("bash")
        .arg("-n")
        .arg(tools.join("xot.sh"))
        .output()
        .expect("bash runs");
    assert!(
        checked.status.success(),
        "xot.sh is not valid shell: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
}

/// `run.sh --signed-zone` and its control are parsed, read from `signed-zone.sh`, written up in the
/// README and run by the workflow, and the script is valid shell.
#[test]
fn the_forms_with_signed_zones_are_wired() {
    let tools = workspace().join("tools/differential");
    let read = |file: PathBuf| std::fs::read_to_string(&file).expect("a file of the tool");
    let run = read(tools.join("run.sh"));
    assert!(run.contains(". \"$here/signed-zone.sh\"\n\tsigned_zone_run"));
    let readme = read(tools.join("README.md"));
    let workflow = read(workspace().join(".github/workflows/scheduled.yml"));
    for (form, value) in [
        ("--signed-zone", "yes"),
        ("--signed-zone-control", "control"),
    ] {
        let parsed = format!("{form}) form \"$1\"; SIGNED={value}; shift ;;");
        assert!(run.contains(&parsed), "run.sh does not parse {form}");
        let line = format!("./tools/differential/run.sh {form}\n");
        assert!(readme.contains(&line), "the README does not name {form}");
        assert!(
            workflow.contains(&line),
            "scheduled.yml does not run {form}"
        );
    }
    let script = tools.join("signed-zone.sh");
    let checked = Command::new("bash").arg("-n").arg(script).status();
    assert!(checked.expect("bash runs").success(), "signed-zone.sh");
}

/// The listeners of a process in the form that `sockets.py` reads: one socket in the table of TCP,
/// in the state LISTEN, on 127.0.0.1:5303.
const LISTENING_5303: &str = "fd socket:[4242]\n== tcp\n  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:14B7 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 0 0 0\n";

/// `sockets.py --expect-tcp` asks for a TCP listener on each port, and fails where one is missing.
#[test]
fn sockets_asks_for_each_tcp_port_it_is_given() {
    let run = |ports: &[&str]| {
        let mut command = Command::new("python3");
        command
            .arg("-I")
            .arg(workspace().join("tools/differential/sockets.py"))
            .args(["--who", "test"]);
        for port in ports {
            command.args(["--expect-tcp", port]);
        }
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("python3 runs");
        std::io::Write::write_all(
            child.stdin.as_mut().expect("a pipe"),
            LISTENING_5303.as_bytes(),
        )
        .expect("the snapshot is written");
        child.wait_with_output().expect("sockets.py ends")
    };
    let held = run(&["5303"]);
    assert!(held.status.success(), "5303 is listened on: {held:?}");
    let missing = run(&["5303", "5304"]);
    assert_eq!(missing.status.code(), Some(1), "5304 is not listened on");
    assert!(
        String::from_utf8_lossy(&missing.stdout)
            .contains("does not listen on 127.0.0.1:5304 over TCP"),
        "{missing:?}"
    );
}

/// The tripwire of `--xot` writes its file once it listens, records the first octet of a
/// connection and each datagram, and reads a connection that sends nothing as `null`.
#[test]
fn the_tripwire_records_the_first_octet_and_the_datagrams() {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    let port = TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("an address")
        .port();
    let directory = std::env::temp_dir().join(format!("tadoru-tripwire-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a scratch directory");
    let file = directory.join("seen.json");
    // A guard, so a failed read below never leaves the tripwire running.
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
        }
    }
    let _tripwire = Stop(
        Command::new("python3")
            .arg("-I")
            .arg(workspace().join("tools/differential/xot-tripwire.py"))
            .args(["--port", &port.to_string(), "--out"])
            .arg(&file)
            .spawn()
            .expect("python3 runs"),
    );
    let read = |wanted: &dyn Fn(&str) -> bool| {
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&file)
                && wanted(&text)
            {
                return text;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the tripwire never wrote the wanted state");
    };
    read(&|text| text.contains("\"connections\": 0"));
    TcpStream::connect(("127.0.0.1", port))
        .expect("the tripwire listens")
        .write_all(&[0x16, 3, 1])
        .expect("a write");
    read(&|text| text.contains("\"first_octets\": [22]"));
    TcpStream::connect(("127.0.0.1", port)).expect("the tripwire listens");
    UdpSocket::bind("127.0.0.1:0")
        .expect("a socket")
        .send_to(b"x", ("127.0.0.1", port))
        .expect("a datagram");
    let text = read(&|text| text.contains("\"datagrams\": 1") && text.contains("[22, null]"));
    std::fs::remove_dir_all(&directory).expect("the scratch is removed");
    assert!(text.contains("\"connections\": 2"), "{text}");
}

/// The words of each line of a file of `tools/differential/unbound/`, with comments left out.
fn unbound_lines(file: &str) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(fixture().join("unbound").join(file)).expect(file);
    text.lines()
        .map(|line| {
            line.split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_string)
                .collect()
        })
        .filter(|words: &Vec<String>| !words.is_empty())
        .collect()
}

/// An empty directory for one run of the comparison with Unbound.
fn unbound_scratch() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "tadoru-unbound-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&directory).expect("a scratch directory");
    directory
}

/// `compare.py` of the runs against Unbound, over the saved answers `saved` and the files given. It
/// answers with the exit status and what the run printed. The last line of a whole run is added here.
fn judged(names: &str, known: &str, saved: &str) -> (Option<i32>, String) {
    judged_with(names, known, saved, None, &[])
}

/// The saved answers with the last line of a whole run, which has the number of its passes.
fn whole(saved: &str) -> String {
    let passes = saved
        .lines()
        .filter_map(|line| line.split(' ').next()?.parse::<u32>().ok())
        .max();
    format!("{}\nwhole {}\n", saved.trim_end(), passes.unwrap_or(1))
}

/// [`judged`] with a popularity list and more options.
fn judged_with(
    names: &str,
    known: &str,
    saved: &str,
    popular: Option<&str>,
    more: &[&str],
) -> (Option<i32>, String) {
    judged_as_saved(names, known, &whole(saved), popular, more)
}

/// [`judged_with`] over the file as it is, with no last line added.
fn judged_as_saved(
    names: &str,
    known: &str,
    saved: &str,
    popular: Option<&str>,
    more: &[&str],
) -> (Option<i32>, String) {
    let directory = unbound_scratch();
    for (file, text) in [("names", names), ("known", known), ("saved", saved)] {
        std::fs::write(directory.join(file), text).expect("a file of the run");
    }
    let mut command = Command::new("python3");
    command
        .arg("-I")
        .arg(fixture().join("unbound/compare.py"))
        .arg("--names")
        .arg(directory.join("names"))
        .arg("--known")
        .arg(directory.join("known"))
        .arg("--replay")
        .arg(directory.join("saved"))
        .args(more);
    if let Some(list) = popular {
        std::fs::write(directory.join("popular"), list).expect("a popularity list");
        command.arg("--popular").arg(directory.join("popular"));
    }
    let output = command.output().expect("python3 runs");
    std::fs::remove_dir_all(&directory).expect("the scratch is removed");
    (output.status.code(), printed(&output))
}

/// What a run printed on both of its outputs.
fn printed(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Each question against Unbound reads, and has either the outcome that both servers must give or a
/// known difference. The list holds each outcome that the run is for, so a list cut down to answers
/// that no server validates does not pass.
#[test]
fn every_scratch_name_has_an_outcome_or_a_known_difference() {
    let known: Vec<Vec<String>> = unbound_lines("scratch-known.txt");
    let mut outcomes = Vec::new();
    for words in unbound_lines("scratch-names.txt") {
        assert!(
            words[0].ends_with('.') && Name::from_text(&words[0]).is_some(),
            "{} is not an absolute name",
            words[0]
        );
        assert!(
            RecordType::parse(&words[1]).is_some(),
            "{} is not a type",
            words[1]
        );
        match words.get(2) {
            Some(outcome) => outcomes.push(outcome.clone()),
            None => assert!(
                known.iter().any(|line| line[..2] == words[..2]),
                "{} {} has no outcome and no known difference",
                words[0],
                words[1]
            ),
        }
    }
    for outcome in [
        "NOERROR+ad",
        "NXDOMAIN+ad",
        "NOERROR",
        "NXDOMAIN",
        "SERVFAIL",
    ] {
        assert!(
            outcomes.iter().any(|has| has == outcome),
            "no name expects {outcome}"
        );
    }
}

/// The names and the known differences of the repository pass the comparison where both servers give
/// what the files say. So the two files read together.
#[test]
fn the_scratch_files_pass_the_comparison_that_reads_them() {
    let names = std::fs::read_to_string(fixture().join("unbound/scratch-names.txt"))
        .expect("scratch-names.txt");
    let known = std::fs::read_to_string(fixture().join("unbound/scratch-known.txt"))
        .expect("scratch-known.txt");
    let differences = unbound_lines("scratch-known.txt");
    let saved: String = unbound_lines("scratch-names.txt")
        .iter()
        .map(|words| {
            let (ours, theirs) = match words.get(2) {
                Some(both) => (both, both),
                None => {
                    let line = differences
                        .iter()
                        .find(|line| line[..2] == words[..2])
                        .expect("a known difference");
                    (&line[2], &line[3])
                }
            };
            format!("1 {} {} {ours} {theirs}\n", words[0], words[1])
        })
        .collect();
    let (status, said) = judged(&names, &known, &saved);
    assert_eq!(status, Some(0), "{said}");
}

/// The comparison fails for each kind of difference, and only there. An outcome that both servers
/// share still fails where the line expects another, so two servers that break in one way are seen.
#[test]
fn the_comparison_with_unbound_fails_for_each_kind_of_difference() {
    let names = "a.test. A NOERROR+ad\nb.test. A\n";
    let known = "b.test. A NOERROR NOERROR+ad a reason\n";
    let whole = "1 b.test. A NOERROR NOERROR+ad\n";
    for (saved, status, says) in [
        (
            "1 a.test. A NOERROR+ad NOERROR+ad",
            0,
            "agree   1 a.test. A",
        ),
        ("1 a.test. A NOERROR+ad NOERROR", 1, "DIFFER  1 a.test. A"),
        ("1 a.test. A NOERROR NOERROR+ad", 1, "DIFFER  1 a.test. A"),
        ("1 a.test. A SERVFAIL NOERROR+ad", 1, "DIFFER  1 a.test. A"),
        // The code alone, with the same AD bit on both sides.
        (
            "1 a.test. A NXDOMAIN+ad NOERROR+ad",
            1,
            "DIFFER  1 a.test. A",
        ),
        ("1 a.test. A SERVFAIL NOERROR", 1, "DIFFER  1 a.test. A"),
        ("1 a.test. A none NOERROR+ad", 1, "gave no answer"),
        ("1 a.test. A none none", 1, "gave no answer"),
        ("1 a.test. A SERVFAIL SERVFAIL", 1, "WRONG   1 a.test. A"),
        ("1 a.test. A NOERROR NOERROR", 1, "WRONG   1 a.test. A"),
        // The second pass counts as the first does.
        (
            "1 a.test. A NOERROR+ad NOERROR+ad\n2 a.test. A NOERROR+ad NOERROR\n2 b.test. A NOERROR NOERROR+ad",
            1,
            "DIFFER  2 a.test. A",
        ),
    ] {
        let (got, said) = judged(names, known, &format!("{saved}\n{whole}"));
        assert_eq!(got, Some(status), "{saved}: {said}");
        assert!(said.contains(says), "{saved}: {said}");
        assert!(said.contains("known   1 b.test. A"), "{saved}: {said}");
    }
}

/// A known difference covers its own pair of outcomes, and fails once the servers agree. A line that
/// cannot be checked is refused before any answer is judged.
#[test]
fn a_known_difference_covers_its_pair_alone_and_goes_stale() {
    let names = "a.test. A\nb.test. A NOERROR\n";
    let good = "a.test. A NOERROR NOERROR+ad a reason\n";
    let answer = |pair: &str| format!("1 a.test. A {pair}\n1 b.test. A NOERROR NOERROR\n");
    for (known, pair, status, says) in [
        (good, "NOERROR NOERROR+ad", 0, "known   1 a.test. A"),
        (good, "NOERROR+ad NOERROR", 1, "DIFFER  1 a.test. A"),
        (good, "SERVFAIL NOERROR+ad", 1, "DIFFER  1 a.test. A"),
        (good, "NOERROR+ad NOERROR+ad", 1, "STALE   1 a.test. A"),
        (
            "a.test. A NOERROR NOERROR+ad\n",
            "NOERROR NOERROR+ad",
            2,
            "a reason",
        ),
        (
            "a.test. A NOERROR NOERROR a reason\n",
            "NOERROR NOERROR",
            2,
            "are the same",
        ),
        (
            "a.test. A NOERROR SECURE a reason\n",
            "NOERROR NOERROR",
            2,
            "SECURE is not an outcome",
        ),
        (
            "c.test. A NOERROR NOERROR+ad a reason\n",
            "NOERROR NOERROR",
            2,
            "no question asks c.test. A",
        ),
        (
            "b.test. A NOERROR NOERROR+ad a reason\n",
            "NOERROR NOERROR",
            2,
            "expects one outcome of both",
        ),
    ] {
        let (got, said) = judged(names, known, &answer(pair));
        assert_eq!(got, Some(status), "{known}{pair}: {said}");
        assert!(said.contains(says), "{known}{pair}: {said}");
    }
    let (got, said) = judged(names, good, "1 b.test. A NOERROR NOERROR\n");
    assert_eq!(got, Some(2), "a question with no saved answer: {said}");
    assert!(
        said.contains("pass 1 holds no answer to a.test. A"),
        "{said}"
    );
}

/// A saved run is judged only as a whole. A file that stops inside a pass, that lacks a pass, or that
/// holds a word that is no outcome is refused before any answer is judged.
#[test]
fn a_saved_run_that_is_not_whole_is_refused() {
    let names = "a.test. A NOERROR\nb.test. A\n";
    let first = "1 a.test. A NOERROR NOERROR\n1 b.test. A NOERROR NOERROR\n";
    let second = "2 a.test. A NOERROR NOERROR\n2 b.test. A NOERROR NOERROR\n";
    let (status, said) = judged(names, "", &format!("{first}{second}"));
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("4 of 4 answers pass"), "{said}");
    for (saved, says) in [
        (
            format!("{first}2 a.test. A NOERROR NOERROR\n"),
            "pass 2 holds no answer to b.test. A",
        ),
        (second.to_string(), "pass 1 holds no answer to a.test. A"),
        (
            format!("{first}{}", second.replace("2 ", "3 ")),
            "pass 2 holds no answer to a.test. A",
        ),
        (
            format!("{first}1 a.test. A NOERROR NOERROR\n"),
            "pass 1 holds a.test. A twice",
        ),
        (String::new(), "pass 1 holds no answer to a.test. A"),
        (
            first.replace("b.test. A NOERROR NOERROR", "b.test. A NOERR NOERR"),
            "NOERR is not an outcome",
        ),
        (
            first.replace("b.test. A NOERROR NOERROR", "b.test. A NOERROR nothing"),
            "nothing is not an outcome",
        ),
        (
            first.replace("1 b.test.", "0 b.test."),
            "a line is a pass, a name",
        ),
    ] {
        let (status, said) = judged(names, "", &saved);
        assert_eq!(status, Some(2), "{saved}: {said}");
        assert!(said.contains(says), "{saved}: {said}");
        assert!(!said.contains("answers pass"), "{saved}: {said}");
    }
    // The last line: none, where the run stopped between two passes or inside one, one that names
    // another number of passes, and one that is not the last.
    for (saved, says) in [
        (first.to_string(), "no last line"),
        (format!("{first}{second}"), "no last line"),
        (String::new(), "no last line"),
        (
            format!("{first}whole 2\n"),
            "pass 2 holds no answer to a.test. A",
        ),
        (
            format!("{first}{second}whole 1\n"),
            "holds 2 passes, and its last line says 1",
        ),
        (
            format!("{first}whole 1\n{second}"),
            "a line comes after the last one",
        ),
        (format!("{first}whole\n"), "a line is a pass, a name"),
    ] {
        let (status, said) = judged_as_saved(names, "", &saved, None, &[]);
        assert_eq!(status, Some(2), "{saved}: {said}");
        assert!(said.contains(says), "{saved}: {said}");
        assert!(!said.contains("answers pass"), "{saved}: {said}");
    }
    // No answer is a word of the record, and fails as a difference.
    let (status, said) = judged(
        names,
        "",
        &first.replace("b.test. A NOERROR", "b.test. A none"),
    );
    assert_eq!(status, Some(1), "{said}");
}

/// `root-anchors.txt` holds the keys that this server has built in. A scratch run marks these as
/// removed, so a key that is missing there would stay trusted beside the key of the scratch root.
/// `anchors.py` prints the tags, and writes each key in its state.
#[test]
fn the_root_keys_of_the_runs_are_the_built_in_keys() {
    let text = std::fs::read_to_string(fixture().join("unbound/root-anchors.txt"))
        .expect("root-anchors.txt");
    let held: Vec<String> = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    let built_in: Vec<String> = resolver::anchors::ROOT_ANCHORS
        .iter()
        .map(|key| {
            format!(
                ". IN DNSKEY {} 3 {} {}",
                key.flags.value(),
                key.algorithm.value(),
                key.public_key
            )
        })
        .collect();
    assert_eq!(held, built_in);

    let directory =
        std::env::temp_dir().join(format!("tadoru-unbound-anchors-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a scratch directory");
    let scratch = directory.join("anchor.key");
    // The Ed25519 key of RFC 8080 section 6.1, whose tag is 3613.
    std::fs::write(
        &scratch,
        ".\tIN\tDNSKEY\t257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= ;{id = 3613 (ksk)}\n",
    )
    .expect("a key");
    let out = directory.join("trust-anchors.toml");
    let output = Command::new("python3")
        .arg("-I")
        .arg(fixture().join("unbound/anchors.py"))
        .arg("--keys")
        .arg(&scratch)
        .arg("--removed")
        .arg(fixture().join("unbound/root-anchors.txt"))
        .arg("--out")
        .arg(&out)
        .output()
        .expect("python3 runs");
    let wrote = std::fs::read_to_string(&out).unwrap_or_default();
    std::fs::remove_dir_all(&directory).expect("the scratch is removed");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "3613\n");
    let states: Vec<&str> = wrote
        .lines()
        .filter(|line| line.starts_with("tag") || line.starts_with("state"))
        .collect();
    assert_eq!(
        states,
        [
            "tag = 3613",
            "state = \"valid\"",
            "tag = 20326",
            "state = \"removed\"",
            "tag = 38696",
            "state = \"removed\"",
        ]
    );
}

/// The two forms with Unbound are parsed, written up in the README and run by the workflow. Their
/// scripts are valid shell. The image names its base by digest and its packages by one time of the
/// snapshot archive. The control names the two zones that its lines are about.
#[test]
fn the_unbound_forms_are_wired_and_their_files_read() {
    let tools = fixture();
    let read = |file: &str| std::fs::read_to_string(tools.join(file)).expect(file);
    let (run, readme) = (read("run.sh"), read("README.md"));
    let workflow = std::fs::read_to_string(workspace().join(".github/workflows/scheduled.yml"))
        .expect("scheduled.yml");
    for form in ["scratch", "control"] {
        assert!(
            run.contains(&format!(
                "--unbound-{form}) form \"$1\"; UNBOUND_RUN={form}; shift ;;"
            )),
            "run.sh does not parse --unbound-{form} as a form"
        );
        let command = format!("tools/differential/run.sh --unbound-{form}\n");
        assert!(readme.contains(&command), "the README has no {command}");
        assert!(
            workflow.contains(&format!("run: ./{command}")),
            "scheduled.yml does not run {command}"
        );
    }
    for script in ["unbound.sh", "unbound/zones.sh"] {
        let checked = Command::new("bash")
            .arg("-n")
            .arg(tools.join(script))
            .output()
            .expect("bash runs");
        assert!(checked.status.success(), "{script}: {checked:?}");
    }
    let image = read("unbound/Dockerfile");
    let base = image
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("a base image");
    let digest = base.split("@sha256:").nth(1).expect("a base by digest");
    assert!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{base}"
    );
    assert!(
        image.contains("snapshot.debian.org/archive/$1/$SNAPSHOT"),
        "the packages come from no fixed time"
    );
    let script = read("unbound.sh");
    let zones: Vec<&str> = script
        .lines()
        .find_map(|line| line.strip_prefix("UNVALIDATED=(")?.strip_suffix(')'))
        .expect("the zones of the control")
        .split(' ')
        .collect();
    let control = read("unbound/control.txt");
    let lines: Vec<&str> = control
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    for zone in &zones {
        assert!(
            lines
                .iter()
                .any(|line| line.contains(&format!(".{zone}. "))),
            "control.txt has no line of {zone}"
        );
    }
    assert!(
        lines.iter().all(|line| line.starts_with("DIFFER  ")
            && zones
                .iter()
                .any(|zone| line.contains(&format!(".{zone}. ")))),
        "control.txt has a line of another zone"
    );
}

/// The files of the live form read and pass where both servers give what the files say. A line with
/// no outcome and no known difference asks for agreement alone, and few lines do. The list asks for a
/// zone of each algorithm and for zones that must fail.
#[test]
fn the_live_files_pass_the_comparison_that_reads_them() {
    let read =
        |file: &str| std::fs::read_to_string(fixture().join("unbound").join(file)).expect(file);
    let differences = unbound_lines("live-known.txt");
    let lines = unbound_lines("live-names.txt");
    let mut saved = String::new();
    for words in &lines {
        assert!(
            Name::from_text(&words[0]).is_some() && RecordType::parse(&words[1]).is_some(),
            "{words:?} is not a question"
        );
        let (ours, theirs) = match differences.iter().find(|line| line[..2] == words[..2]) {
            Some(line) => (line[2].as_str(), line[3].as_str()),
            None => {
                let both = words.get(2).map_or("NOERROR", String::as_str);
                (both, both)
            }
        };
        saved.push_str(&format!("1 {} {} {ours} {theirs}\n", words[0], words[1]));
    }
    let (status, said) = judged(&read("live-names.txt"), &read("live-known.txt"), &saved);
    assert_eq!(status, Some(0), "{said}");

    let expects = |name: &str, outcome: &str| {
        lines
            .iter()
            .any(|words| words[0] == name && words.get(2).is_some_and(|has| has == outcome))
    };
    for algorithm in [
        "rsasha256",
        "rsasha512",
        "ecdsap256sha256",
        "ecdsap384sha384",
        "ed25519",
    ] {
        let name = format!("{algorithm}.extended-dns-errors.com.");
        assert!(expects(&name, "NOERROR+ad"), "{name} is not asked for AD");
    }
    for name in ["dnssec-failed.org.", "brokendnssec.net."] {
        assert!(expects(name, "SERVFAIL"), "{name} is not asked to fail");
    }
}

/// The live form is parsed and written up, and no workflow runs it, since its result depends on
/// zones of other people. Its options stop a run of another form.
#[test]
fn the_live_form_is_wired_and_no_workflow_runs_it() {
    let tools = fixture();
    let run = std::fs::read_to_string(tools.join("run.sh")).expect("run.sh");
    assert!(run.contains("--unbound) form \"$1\"; UNBOUND_RUN=live; shift ;;"));
    let readme = std::fs::read_to_string(tools.join("README.md")).expect("README.md");
    assert!(readme.contains("run.sh --unbound --popular LIST.csv --record outcomes.txt\n"));
    for entry in std::fs::read_dir(workspace().join(".github/workflows")).expect("the workflows") {
        let path = entry.expect("a workflow").path();
        let text = std::fs::read_to_string(&path).expect("a workflow");
        assert!(
            !text
                .split_whitespace()
                .any(|word| word.trim_matches(['"', '\'']) == "--unbound"),
            "{} runs the live form",
            path.display()
        );
    }
    for option in ["--popular", "--record"] {
        let output = Command::new("bash")
            .arg(tools.join("run.sh"))
            .args(["--unbound-scratch", option, "file"])
            .output()
            .expect("bash runs");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            printed(&output).contains("options of --unbound"),
            "{output:?}"
        );
    }
}

/// A popularity list reads in both of its forms. Its names come after those of the names file, a name
/// that is in both keeps its outcome, and a name that is there twice is asked once. A line that is not
/// a domain stops the run, so no line reaches `dig` as anything but a name.
#[test]
fn a_popularity_list_adds_its_first_names() {
    let names = "a.test. A SERVFAIL\n";
    let fails = "1 a.test. A SERVFAIL SERVFAIL\n";
    let whole =
        format!("{fails}1 b.test. A NOERROR+ad NOERROR+ad\n1 xn--c-1ga.test. A NOERROR NOERROR\n");
    for list in [
        "1,b.test\r\n2,a.test\r\n3,xn--c-1ga.test\r\n4,d.test\r\n",
        "B.test\na.test\nb.test\nxn--c-1ga.test\nd.test\n",
    ] {
        let (status, said) = judged_with(names, "", &whole, Some(list), &["--top", "3"]);
        assert_eq!(status, Some(0), "{list}: {said}");
        for says in [
            "the first 3 names of ",
            "  this server: NOERROR 1, NOERROR+ad 1, SERVFAIL 1\n",
            "  Unbound: NOERROR 1, NOERROR+ad 1, SERVFAIL 1\n",
            "3 of 3 answers pass, over 3 questions",
        ] {
            assert!(said.contains(says), "{list}: {said}");
        }
    }
    // A difference on a popular name fails the run as any other does.
    let differs = format!("{fails}1 b.test. A SERVFAIL NOERROR\n");
    let (status, said) = judged_with(names, "", &differs, Some("b.test\n"), &[]);
    assert_eq!(status, Some(1), "{said}");
    assert!(said.contains("DIFFER  1 b.test. A"), "{said}");

    // The outcome of the names file still holds for a name that is in both.
    let wrong = "1 a.test. A NOERROR NOERROR\n";
    let (status, said) = judged_with(names, "", wrong, Some("a.test\n"), &[]);
    assert_eq!(status, Some(1), "{said}");
    assert!(said.contains("WRONG   1 a.test. A"), "{said}");

    for bad in [
        "",
        "rank,domain\n1,b.test\n",
        "1,2,b.test\n",
        "b.test\n\n",
        "-x.test\n",
        "@127.0.0.1\n",
        "b test\n",
        "b..test\n",
        "b.test.\n",
        &format!("{}.test\n", "b".repeat(64)),
    ] {
        let (status, said) = judged_with(names, "", fails, Some(bad), &[]);
        assert_eq!(status, Some(2), "{bad:?}: {said}");
        assert!(said.contains("domain"), "{bad:?}: {said}");
    }
}

/// Two servers with no network give SERVFAIL to each name. So a SERVFAIL of both with no expected
/// outcome does not count as an answer that passes, and more than 5% of the popular names with it in
/// one pass stop the run with 2, whatever else it holds.
#[test]
fn a_run_whose_popular_names_never_resolve_says_nothing() {
    let names = "a.test. A NOERROR\nb.test. A SERVFAIL\nc.test. A\n";
    let list: String = (1..=40)
        .map(|rank| format!("{rank},p{rank}.test\n"))
        .collect();
    let pass = |number: u32, silent: u32, other: &str| {
        let mut saved = format!(
            "{number} a.test. A {other} NOERROR\n{number} b.test. A SERVFAIL SERVFAIL\n\
             {number} c.test. A SERVFAIL SERVFAIL\n"
        );
        for rank in 1..=40 {
            let code = if rank <= silent {
                "SERVFAIL"
            } else {
                "NOERROR"
            };
            saved.push_str(&format!("{number} p{rank}.test. A {code} {code}\n"));
        }
        saved
    };
    for (saved, status, says) in [
        // 2 of 40 is 5%, and 3 is more.
        (pass(1, 2, "NOERROR"), 0, "40 of 43 answers pass"),
        (
            pass(1, 3, "NOERROR"),
            2,
            "3 of 40 popular names are UNKNOWN in pass 1",
        ),
        (
            pass(1, 40, "NOERROR"),
            2,
            "40 of 40 popular names are UNKNOWN in pass 1",
        ),
        (
            pass(1, 0, "NOERROR") + &pass(2, 3, "NOERROR"),
            2,
            "3 of 40 popular names are UNKNOWN in pass 2",
        ),
        (pass(1, 2, "SERVFAIL"), 1, "DIFFER  1 a.test. A"),
        (pass(1, 3, "SERVFAIL"), 2, "says nothing"),
    ] {
        let (got, said) = judged_with(names, "", &saved, Some(&list), &[]);
        assert_eq!(got, Some(status), "{said}");
        assert!(said.contains(says), "{says}: {said}");
        // A line of the names file is UNKNOWN too, and alone it does not stop the run. A line that
        // expects SERVFAIL is not.
        assert!(said.contains("UNKNOWN 1 c.test. A"), "{said}");
        assert!(said.contains("agree   1 b.test. A"), "{said}");
    }
}

/// `compare.py` against a `dig` of the test, over `names`. The table `outcomes` has a line for each
/// name that does not always give NOERROR from both: the name, `ours` or `theirs`, and the outcome of
/// each try in order, whose last one stays. It answers with the exit status, what the run printed,
/// what it recorded, and each question to this server in order.
fn asked_again(
    names: &str,
    outcomes: &str,
    more: &[&str],
) -> (Option<i32>, String, String, Vec<String>) {
    let directory = unbound_scratch();
    for (file, text) in [
        ("names", names),
        ("known", ""),
        ("outcomes", outcomes),
        (
            "fake",
            r#"#!/bin/sh
who=theirs
if [ "$1" = "@127.0.0.1" ]; then who=ours; echo "$5" >>"$FAKE/asked"; fi
echo >>"$FAKE/count-$who-$5"
tried=$(($(wc -l <"$FAKE/count-$who-$5")))
outcome=$(awk -v name="$5" -v who="$who" -v tried="$tried" \
	'$1 == name && $2 == who { at = tried + 2; if (at > NF) at = NF; print $at }' "$FAKE/outcomes")
[ "$outcome" != none ] || exit 9
ad=
case "$outcome" in *+ad) ad=" ad" ;; esac
outcome=${outcome:-NOERROR}
echo ";; ->>HEADER<<- opcode: QUERY, status: ${outcome%+ad}, id: 1"
echo ";; flags: qr rd ra$ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0"
"#,
        ),
    ] {
        std::fs::write(directory.join(file), text).expect("a file of the run");
    }
    // The shell makes the program. A file that this process had open to write could not start while
    // another test forks.
    let output = Command::new("sh")
        .arg("-c")
        .arg(
            r#"mkdir "$FAKE/bin" && cp "$FAKE/fake" "$FAKE/bin/dig" && chmod 700 "$FAKE/bin/dig" &&
PATH="$FAKE/bin:$PATH" && exec python3 -I "$@""#,
        )
        .arg("sh")
        .arg(fixture().join("unbound/compare.py"))
        .args(["--ours", "127.0.0.1:1", "--theirs", "127.0.0.2:1"])
        .args(["--passes", "1", "--pause", "0"])
        .arg("--names")
        .arg(directory.join("names"))
        .arg("--known")
        .arg(directory.join("known"))
        .arg("--record")
        .arg(directory.join("record"))
        .args(more)
        .env("FAKE", &directory)
        .output()
        .expect("sh runs");
    let read = |file: &str| std::fs::read_to_string(directory.join(file)).unwrap_or_default();
    let (recorded, asked) = (read("record"), read("asked"));
    std::fs::remove_dir_all(&directory).expect("the scratch is removed");
    (
        output.status.code(),
        printed(&output),
        recorded,
        asked.lines().map(str::to_string).collect(),
    )
}

/// A question whose failure can pass by itself is asked again up to `--tries`, and one that passes is
/// not. The report has the outcomes of each try that failed. Without the option each question is
/// asked once, as the scratch forms ask.
#[test]
fn a_question_that_failed_for_a_moment_is_asked_again_and_each_try_is_reported() {
    let names =
        "sound.test. A NOERROR\nlate.test. A NOERROR\nnever.test. A\nlast.test. A NOERROR\n";
    let outcomes = "late.test. ours SERVFAIL NOERROR\nnever.test. ours SERVFAIL\n";
    let (status, said, recorded, asked) = asked_again(names, outcomes, &[]);
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(
        asked,
        ["sound.test.", "late.test.", "never.test.", "last.test."]
    );
    assert!(said.contains("DIFFER  1 late.test. A"), "{said}");
    assert!(!said.contains("later try"), "{said}");
    assert!(said.contains("2 of 4 answers pass"), "{said}");
    assert!(
        recorded.contains("1 late.test. A SERVFAIL NOERROR\n"),
        "{recorded}"
    );

    let (status, said, recorded, asked) = asked_again(names, outcomes, &["--tries", "3"]);
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(
        asked,
        [
            "sound.test.",
            "late.test.",
            "never.test.",
            "last.test.",
            "late.test.",
            "never.test.",
            "never.test.",
        ]
    );
    assert!(
        said.contains(
            "1 answers passed on a later try alone:\n  1 late.test. A, on try 2\n    \
             try 1: this server SERVFAIL, Unbound NOERROR\n\n3 of 4 answers pass"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "DIFFER  1 never.test. A: this server SERVFAIL, Unbound NOERROR\n        \
             try 1: this server SERVFAIL, Unbound NOERROR\n        \
             try 2: this server SERVFAIL, Unbound NOERROR\n"
        ),
        "{said}"
    );
    // Each question has one line in the record, with each try, and the last line says that the run is
    // whole. So a replay judges and reports the same.
    let mut lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(lines.pop(), Some("whole 1"), "{recorded}");
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "1 last.test. A NOERROR NOERROR",
            "1 late.test. A SERVFAIL NOERROR NOERROR NOERROR",
            "1 never.test. A SERVFAIL NOERROR SERVFAIL NOERROR SERVFAIL NOERROR",
            "1 sound.test. A NOERROR NOERROR",
        ]
    );
    assert_eq!(
        judged_as_saved(names, "", &recorded, None, &[]),
        (Some(1), said)
    );

    // Several questions at once give the same verdicts.
    let (status, said, _, asked) = asked_again(names, outcomes, &["--tries", "3", "--jobs", "4"]);
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(asked.len(), 7, "{asked:?}");
    assert!(said.contains("3 of 4 answers pass"), "{said}");
}

/// Only no answer, and SERVFAIL where an answer is due, are asked again. An answer where SERVFAIL is
/// expected and a different AD bit fail at once, so a later try cannot hide them. A SERVFAIL of both
/// that nobody expects is asked again. A server that takes back an answer fails.
#[test]
fn a_failure_that_cannot_pass_by_itself_fails_on_its_first_try() {
    for (expected, outcomes, status, tries, says) in [
        // The Bogus zone that validates on a cold cache alone.
        (
            " SERVFAIL",
            "ours NOERROR+ad SERVFAIL\nx.test. theirs SERVFAIL",
            1,
            1,
            "DIFFER",
        ),
        (
            " SERVFAIL",
            "ours NOERROR+ad SERVFAIL\nx.test. theirs none SERVFAIL",
            1,
            1,
            "DIFFER",
        ),
        (
            " NOERROR+ad",
            "ours NOERROR NOERROR+ad\nx.test. theirs NOERROR+ad",
            1,
            1,
            "DIFFER",
        ),
        ("", "ours NOERROR+ad NOERROR", 1, 1, "DIFFER"),
        ("", "ours NXDOMAIN NOERROR", 1, 1, "DIFFER"),
        (
            " NXDOMAIN",
            "ours NOERROR NXDOMAIN\nx.test. theirs NOERROR NXDOMAIN",
            1,
            1,
            "WRONG",
        ),
        // What can pass by itself.
        ("", "ours none NOERROR", 0, 2, "agree"),
        (" NOERROR", "theirs none none NOERROR", 0, 3, "agree"),
        (
            " SERVFAIL",
            "ours SERVFAIL\nx.test. theirs none SERVFAIL",
            0,
            2,
            "agree",
        ),
        (
            " NOERROR",
            "ours SERVFAIL NOERROR\nx.test. theirs SERVFAIL NOERROR",
            0,
            2,
            "agree",
        ),
        (
            "",
            "ours SERVFAIL NOERROR\nx.test. theirs SERVFAIL NOERROR",
            0,
            2,
            "agree",
        ),
        (
            "",
            "ours SERVFAIL\nx.test. theirs SERVFAIL",
            0,
            3,
            "UNKNOWN",
        ),
        // An answer on one try, and another outcome on the last one.
        (
            "",
            "ours NOERROR+ad SERVFAIL\nx.test. theirs SERVFAIL",
            1,
            3,
            "gave NOERROR+ad on try 1",
        ),
        (
            "",
            "ours NOERROR+ad NOERROR\nx.test. theirs SERVFAIL NOERROR",
            1,
            2,
            "gave NOERROR+ad on try 1",
        ),
    ] {
        let names = format!("x.test. A{expected}\n");
        let outcomes = format!("x.test. {outcomes}\n");
        let (got, said, _, asked) = asked_again(&names, &outcomes, &["--tries", "3"]);
        assert_eq!(got, Some(status), "{names}{outcomes}{said}");
        assert_eq!(asked.len(), tries, "{names}{outcomes}{said}");
        assert!(said.contains(says), "{names}{outcomes}{said}");
    }
}

/// The live form asks the root servers before it starts and after the comparison. It passes only where
/// both answer and no answer fails, and a comparison that says nothing stops it with 2.
#[test]
fn the_live_form_stops_where_the_network_is_lost() {
    let script = r#"
set -euo pipefail
here=$1 before=$2 verdict=$3 after=$4
OURS=1 THEIRS=2 POPULAR="" TOP=1 RECORD="" PID=$$ WAIT=1 asked=0
die() { echo "$*" >&2; exit 2; }
fail() { die "$*"; }
. "$here/unbound.sh"
wait_for() { shift; "$@"; }
unbound_images() { :; }
start_live_unbound() { echo started; }
start_validating() { :; }
python3() { return "$verdict"; }
root_servers_answer() { asked=$((asked + 1)); if [ "$asked" = 1 ]; then return "$before"; fi; return "$after"; }
live_run
"#;
    for (before, compared, after, status, started) in [
        ("0", "0", "0", 0, true),
        ("0", "1", "0", 1, true),
        ("0", "2", "0", 2, true),
        ("0", "0", "1", 2, true),
        ("0", "1", "1", 2, true),
        ("1", "0", "0", 2, false),
    ] {
        let output = Command::new("bash")
            .args(["-c", script, "bash"])
            .arg(fixture())
            .args([before, compared, after])
            .output()
            .expect("bash runs");
        let said = printed(&output);
        assert_eq!(
            output.status.code(),
            Some(status),
            "{before} {compared} {after}: {said}"
        );
        assert_eq!(said.contains("started"), started, "{said}");
    }
}
