//! No source file of the server points at the design docs. The docs live in another repository,
//! and they point at the code, not the other way. So no source file outside `console/` holds a
//! docs path, the name of a feature file or of a folder of the design, a decision record, a
//! decision, a phase, a task, a plan label or the ID of a review, an audit or a lane: in a comment,
//! a test name, a message or a configuration file. Nor does it stand in for a page with a vague phrase,
//! such as "the design", "the feature file" or "the storage layout", quote a heading of one in
//! brackets, or name a tool, a lane or an agent of the process. A comment names the rule in words.
//!
//! The scan reads each file of a source kind that git tracks, so a scratch file that nobody
//! committed cannot fail it. Where the tree is no git checkout, or git is not installed, it walks
//! the repository from its root instead. It leaves out the build output, `.git/`, `console/`
//! (which has a scan of its own), `docs/` (the user manual, whose pages are not code) and the data of the fuzz
//! targets. This file holds the patterns and their
//! samples, so the scan leaves it out too. The matcher is written by hand, because the crate has
//! no regular expression engine, and a pattern of `regex` takes no look-around anyway.

#![allow(clippy::unwrap_used, clippy::expect_used)]
/// The three letters of a decision record, written in two parts: the maintainer wants no file of
/// the code to hold them, this one included.
const RECORD: &str = concat!("A", "DR");

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The repository root, one folder above the crate `tadoru`.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate tadoru has a parent folder")
        .to_path_buf()
}

/// This file, which holds every pattern as a sample.
const SELF: &str = "tadoru/tests/docs_pointers.rs";

/// Text that stays in a file although it reads as a pointer, each with why.
const ALLOWED: [(&str, &str, &str); 10] = [
    (
        "tadoru/tests/packaging.rs",
        "\"AGENTS.md\"",
        "a name of a file that the build context of the image leaves out",
    ),
    (
        ".gitignore",
        "AGENTS.md",
        "the ignore entry of the steering file of the agents, a link that each machine keeps",
    ),
    (
        "tadoru/tests/log_file.rs",
        "XXX-24",
        "a time zone in the form of POSIX, 24 hours east of UTC",
    ),
    (
        "crates/resolver/src/chase/tests.rs",
        "(T1)",
        "the name of a moment that the comment of the test defines and uses",
    ),
    (
        "crates/resolver/src/chase/tests.rs",
        "(T2)",
        "the name of a moment that the comment of the test defines and uses",
    ),
    (
        "crates/core/src/task_ended.rs",
        "the task 42 panicked",
        "the text of `TaskEnded`, which names a task of tokio by its number",
    ),
    (
        "crates/core/src/task_ended.rs",
        "the task 7 was cancelled",
        "the text of `TaskEnded`, which names a task of tokio by its number",
    ),
    (
        "tadoru/src/logging/errors/tests.rs",
        "in the task 42 panicked",
        "the line that the panic hook writes, which names a task of tokio by its number",
    ),
    (
        "crates/resolver/testdata/dnssec/rfc4035-appendix-a.zone",
        "KLH-10",
        "the name of a computer in two HINFO records of the RFC, whose signatures cover it",
    ),
    (
        "crates/resolver/testdata/dnssec/rfc4035-appendix-a.zone",
        "TOPS-20",
        "the name of an operating system in a HINFO record of the RFC, whose signature covers it",
    ),
];

/// The folders that hold no source of the server, by name, wherever they are.
const SKIPPED_NAMES: [&str; 3] = ["target", "node_modules", ".git"];

/// The folders under the root that hold no source of the server, or that have a scan of their own.
const SKIPPED_TOP: [&str; 2] = ["console", "docs"];

/// The folders of a fuzz workspace that hold data, not code.
const FUZZ_DATA: [&str; 5] = ["corpus", "artifacts", "coverage", "seeds", "regressions"];

/// Whether `name` is a file of a source kind: code, a manifest, a workflow, a script, a unit, a
/// zone, a text file of a test, or an ignore file.
fn is_source(name: &str) -> bool {
    let kinds = [
        ".rs", ".toml", ".yml", ".yaml", ".sh", ".py", ".c", ".service", ".zone", ".txt",
    ];
    kinds.iter().any(|kind| name.ends_with(kind))
        || ["Dockerfile", ".gitignore", ".dockerignore"].contains(&name)
        || name.ends_with(".Dockerfile")
}

/// Whether the scan reads the file at `relative`, a path under the root with `/` between its
/// parts: a file of a source kind outside the folders that the scan leaves out.
fn kept(relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    let fuzz_data = parts
        .windows(2)
        .any(|pair| pair[0] == "fuzz" && FUZZ_DATA.contains(&pair[1]));
    !(parts.iter().any(|part| SKIPPED_NAMES.contains(part))
        || SKIPPED_TOP.contains(&parts[0])
        || fuzz_data)
        && parts.last().is_some_and(|name| is_source(name))
}

/// The source files that git tracks under `top`, or `None` where `top` is no git checkout or
/// git is not installed. A worktree holds a file `.git`, and a clone a folder. A file that the
/// index names and the tree lacks, or a link, is not read.
fn tracked(top: &Path) -> Option<Vec<String>> {
    if !top.join(".git").exists() {
        return None;
    }
    let output = match Command::new("git")
        .arg("-C")
        .arg(top)
        .args(["ls-files", "-z"])
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => panic!("git ls-files: {error}"),
    };
    assert!(
        output.status.success(),
        "git ls-files: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed = String::from_utf8(output.stdout).expect("git lists the paths in UTF-8");
    Some(
        listed
            .split('\0')
            .filter(|path| !path.is_empty() && kept(path))
            .filter(|path| {
                fs::symlink_metadata(top.join(path)).is_ok_and(|kind| kind.file_type().is_file())
            })
            .map(str::to_string)
            .collect(),
    )
}

/// Each source file under `folder`, as a path relative to `top` with `/` between its parts.
fn source_files(top: &Path, folder: &Path, found: &mut Vec<String>) {
    let entries = fs::read_dir(folder).unwrap_or_else(|error| panic!("{folder:?}: {error}"));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{folder:?}: {error}"));
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // A link can lead out of the repository, or into a loop.
        let kind = fs::symlink_metadata(&path).unwrap_or_else(|error| panic!("{path:?}: {error}"));
        if kind.file_type().is_symlink() {
            continue;
        }
        let relative = path
            .strip_prefix(top)
            .expect("a path under the root")
            .to_string_lossy()
            .replace('\\', "/");
        if kind.is_dir() {
            let at_top = folder == top && SKIPPED_TOP.contains(&name.as_str());
            let fuzz_data = folder.file_name().is_some_and(|parent| parent == "fuzz")
                && FUZZ_DATA.contains(&name.as_str());
            if !(SKIPPED_NAMES.contains(&name.as_str()) || at_top || fuzz_data) {
                source_files(top, &path, found);
            }
        } else if is_source(&name) {
            found.push(relative);
        }
    }
}

/// Whether `byte` belongs to a word, as `\w` reads it. A byte of a character outside ASCII counts.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Whether a word starts at `at`.
fn starts_word(line: &[u8], at: usize) -> bool {
    at == 0 || !is_word(line[at - 1])
}

/// Whether a word ends at `at`.
fn ends_word(line: &[u8], at: usize) -> bool {
    at >= line.len() || !is_word(line[at])
}

/// The number of ASCII digits from `at`.
fn digits(line: &[u8], at: usize) -> usize {
    line.get(at..).map_or(0, |rest| {
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    })
}

/// The folders of the design of the server and of the console.
const DESIGN_FOLDERS: [&str; 28] = [
    "00-project",
    "01-wire-format-and-transports",
    "02-forwarder-and-cache",
    "03-config-store-and-api",
    "04-blocking-and-first-deploy",
    "05-recursive-resolver",
    "06-advanced-cache",
    "07-dnssec-validation",
    "08-encrypted-transports",
    "09-authoritative-zones",
    "10-web-console",
    "11-console-parity",
    "12-zone-replication",
    "13-dnssec-signing",
    "14-clustering",
    "15-dhcp",
    "16-authn-authz",
    "17-plugins",
    "18-ops-polish",
    "99-reference",
    "01-foundation",
    "02-monitor",
    "03-filter",
    "04-server",
    "05-cluster",
    "06-serve",
    "07-parity",
    "server-requests.md",
];

/// A docs path, or the name of a feature file or of a folder of the design, from `at`: the end of
/// the match.
fn docs_name(line: &[u8], at: usize) -> Option<usize> {
    if line[at..].starts_with(b"tadoru-docs") {
        return Some(at + "tadoru-docs".len());
    }
    if line[at..].starts_with(b"admin-portal-gaps.md") && starts_word(line, at) {
        return Some(at + "admin-portal-gaps.md".len());
    }
    // The steering file of the agents, a link into the docs repository.
    let agents = at + "AGENTS.md".len();
    if starts_word(line, at) && line[at..].starts_with(b"AGENTS.md") && ends_word(line, agents) {
        return Some(agents);
    }
    if starts_word(line, at) && line[at..].starts_with(b"docs/") {
        let after = at + "docs/".len();
        if digits(line, after) == 2 && line.get(after + 2) == Some(&b'-') {
            return Some(after + 3);
        }
    }
    for folder in DESIGN_FOLDERS {
        let end = at + folder.len();
        if starts_word(line, at)
            && line[at..].starts_with(folder.as_bytes())
            && ends_word(line, end)
        {
            return Some(end);
        }
    }
    // A feature file: two digits, a hyphen, words of small letters and digits, then `.md`.
    if starts_word(line, at) && digits(line, at) == 2 && line.get(at + 2) == Some(&b'-') {
        let name = &line[at + 3..];
        let stem = name
            .iter()
            .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || **b == b'-')
            .count();
        let words = &name[..stem];
        let well_formed = !words.is_empty()
            && !words.starts_with(b"-")
            && !words.ends_with(b"-")
            && !words.windows(2).any(|pair| pair == b"--");
        let end = at + 3 + stem + ".md".len();
        if well_formed && name[stem..].starts_with(b".md") && ends_word(line, end) {
            return Some(end);
        }
    }
    None
}

/// A decision record, a decision, a phase, a task, a server or console version as a stage, a
/// point of a decision record, or a label of a plan, from `at`: the end of the match.
fn plan_name(line: &[u8], at: usize) -> Option<usize> {
    if !starts_word(line, at) {
        return None;
    }
    let rest = &line[at..];
    // `word` then an optional `s`, then one of `gaps`, then digits.
    let numbered = |word: &[u8], gaps: &[u8]| -> Option<usize> {
        if !rest.starts_with(word) {
            return None;
        }
        let mut next = at + word.len();
        if line.get(next) == Some(&b's') {
            next += 1;
        }
        let gap = *line.get(next)?;
        (gaps.contains(&gap) && digits(line, next + 1) > 0).then_some(next + 1)
    };
    if let Some(number) = numbered(RECORD.as_bytes(), b"- ") {
        return Some(number + digits(line, number));
    }
    let counted: [&[u8]; 3] = [b"decision", b"Decision", b"(point"];
    for word in counted {
        if let Some(number) = numbered(word, b" ") {
            return Some(number + digits(line, number));
        }
    }
    let phases: [&[u8]; 2] = [b"phase", b"Phase"];
    for word in phases {
        if let Some(number) = numbered(word, b" ")
            && digits(line, number) == 2
            && ends_word(line, number + 2)
        {
            return Some(number + 2);
        }
    }
    // A task: `task 15`, `task 11c`, `task 8a5e`, `task 17e1`.
    let tasks: [&[u8]; 2] = [b"task", b"Task"];
    for word in tasks {
        if let Some(number) = numbered(word, b" ") {
            let mut end = number + digits(line, number);
            while line.get(end).is_some_and(u8::is_ascii_lowercase) {
                end += 1;
                end += digits(line, end);
            }
            if ends_word(line, end) {
                return Some(end);
            }
        }
    }
    let features: [&[u8]; 2] = [b"feature", b"Feature"];
    for word in features {
        if let Some(number) = numbered(word, b" ")
            && digits(line, number) == 2
            && ends_word(line, number + 2)
        {
            return Some(number + 2);
        }
    }
    // A version of the plan as a stage: "a server before 11.02", not an address.
    for word in [
        "server", "Server", "console", "Console", "feature", "Feature", "before", "after", "since",
        "from", "until",
    ] {
        let number = at + word.len() + 1;
        if rest.starts_with(word.as_bytes())
            && line.get(number - 1) == Some(&b' ')
            && digits(line, number) == 2
            && line.get(number + 2) == Some(&b'.')
            && digits(line, number + 3) == 2
            && ends_word(line, number + 5)
            && !(line.get(number + 5) == Some(&b'.') && digits(line, number + 6) > 0)
            && !followed_by_unit(line, number + 5)
        {
            return Some(number + 5);
        }
    }
    // A step of a plan: `L1a`, `L2d2b`, `L1a1`.
    if rest.len() >= 3
        && rest[0] == b'L'
        && rest[1].is_ascii_digit()
        && rest[2].is_ascii_lowercase()
    {
        let end = at
            + rest
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
        // Short, as a step is: a long run such as base64 is data.
        if ends_word(line, end) && end - at <= 6 {
            return Some(end);
        }
    }
    // A question of a plan, and a review folder.
    if rest.starts_with(b"Q") && digits(line, at + 1) > 0 {
        let end = at + 1 + digits(line, at + 1);
        if line[end..].starts_with(b" of the plan") {
            return Some(end + " of the plan".len());
        }
    }
    if rest.starts_with(b"r-b") && digits(line, at + 3) > 0 {
        let end = at + 3 + digits(line, at + 3);
        return ends_word(line, end).then_some(end);
    }
    // A lane, such as F188.
    if rest.first() == Some(&b'F') && digits(line, at + 1) == 3 && ends_word(line, at + 4) {
        return Some(at + 4);
    }
    None
}

/// Whether a unit of a measure follows `at`, as in "from 10.25 ms": then the number is a measure,
/// not a stage of the plan.
fn followed_by_unit(line: &[u8], at: usize) -> bool {
    let units = [
        "ms", "s", "us", "µs", "ns", "%", "B", "KiB", "MiB", "GiB", "KB", "MB", "GB", "seconds",
        "minutes",
    ];
    line.get(at) == Some(&b' ')
        && units.iter().any(|unit| {
            line[at + 1..].starts_with(unit.as_bytes()) && ends_word(line, at + 1 + unit.len())
        })
}

/// The first parts of a name with a hyphen and a number that name a standard or an algorithm, not a
/// finding: `SHA-256`, `SHA2-512`, `P-256`, `AES-128-CBC`, `PBE-SHA1-RC2-128`, `DNS-01`,
/// `ML-KEM-768`, `X86-64`.
const NOT_FINDINGS: [&str; 48] = [
    "SHA", "SHA1", "SHA2", "SHA3", "AES", "P", "UTF", "ISO", "RFC", "X", "ED", "MD", "HMAC", "PBE",
    "RC2", "RC4", "CRC", "DNS", "TLS", "HTTP", "IP", "POSIX", "GPL", "LGPL", "UCS", "FIPS", "NIST",
    "DES", "CVE", "IEEE", "ECMA", "ANSI", "IEC", "CP", "SECP", "PKCS", "TCP", "UDP", "UTC", "GMT",
    "RSA", "EUI", "MAC", "ECDSA", "SHAKE", "KECCAK", "ML", "X86",
];

/// The parts of an audit: `SEC-1`, `PERF-6`, `UI-12`.
const AUDITS: [&str; 5] = ["SEC", "ARCH", "PERF", "UI", "DOC"];

/// The ID of a review, an audit or a plan pass, from `at`: `SR-A-012`, `R-RET3-001`, `A-FS-002`,
/// `QS-C01`, `SB-01`, `SWA-07`, `M11-05`, `RW-003`, `PERF-6`. The end of the match.
fn finding(line: &[u8], at: usize) -> Option<usize> {
    // A finding is a whole token: `KEM-768` inside `ML-KEM-768` is none.
    if !starts_word(line, at) || !line[at].is_ascii_uppercase() || at > 0 && line[at - 1] == b'-' {
        return None;
    }
    let run = line[at..]
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'-')
        .count();
    let mut end = at + run;
    while end > at && line[end - 1] == b'-' {
        end -= 1;
    }
    if !ends_word(line, end) {
        return None;
    }
    let token = std::str::from_utf8(&line[at..end]).ok()?;
    let parts: Vec<&str> = token.split('-').collect();
    let (first, last) = (parts[0], *parts.last()?);
    if parts.len() < 2 || parts.iter().any(|part| part.is_empty()) || NOT_FINDINGS.contains(&first)
    {
        return None;
    }
    let numeric = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if AUDITS.contains(&first) && parts.len() == 2 && numeric(last) {
        return Some(end);
    }
    let first_ok = first.len() <= 6 && first.as_bytes()[0].is_ascii_uppercase();
    let middle_ok = parts[1..parts.len() - 1].iter().all(|part| part.len() <= 5);
    let last_bytes = last.as_bytes();
    let three = match last_bytes {
        [a, rest @ ..] if a.is_ascii_uppercase() => rest,
        rest => rest,
    };
    let three = match three {
        [rest @ .., z] if z.is_ascii_uppercase() => rest,
        rest => rest,
    };
    let three_digits = three.len() == 3 && three.iter().all(u8::is_ascii_digit);
    let letter_two = last_bytes.len() == 3
        && last_bytes[0].is_ascii_uppercase()
        && last_bytes[1..].iter().all(u8::is_ascii_digit);
    let two_digits = parts.len() == 2 && first.len() >= 2 && last.len() == 2 && numeric(last);
    (first_ok && middle_ok && (three_digits || letter_two || two_digits)).then_some(end)
}

/// The label of a rule or of a step of a plan, such as `G2`, `W4`, `R18` or `R5c`, from `at`, where
/// it stands as a label: in brackets, before a colon, or as the first word of a comment. The end of
/// the match. `H2` and `H3` name versions of HTTP, not labels.
fn label(line: &[u8], at: usize) -> Option<usize> {
    let token = |from: usize| -> Option<usize> {
        if !line.get(from)?.is_ascii_uppercase() || digits(line, from + 1) == 0 {
            return None;
        }
        let mut end = from + 1 + digits(line, from + 1);
        for _ in 0..2 {
            if line.get(end).is_some_and(u8::is_ascii_lowercase) {
                end += 1;
            }
        }
        (!matches!(&line[from..end], b"H2" | b"H3")).then_some(end)
    };
    let space_or_end = |at: usize| line.get(at).is_none_or(|b| *b == b' ');
    // Only in a comment: in code, `const T0: u64` and `Some(V6)` name values.
    let before = String::from_utf8_lossy(&line[..at]);
    let commented = in_comment(line, at);
    let in_string = before.ends_with('"');
    if !commented && !in_string {
        return None;
    }
    // Labels in a list, `G2, G4` or `R5a and R5b`, each a label: the end of the last one.
    let list = |from: usize| -> Option<usize> {
        let mut end = token(from)?;
        loop {
            let next = [&b", "[..], b" and "]
                .into_iter()
                .find(|gap| line[end..].starts_with(gap))
                .and_then(|gap| token(end + gap.len()));
            match next {
                Some(after) => end = after,
                None => return Some(end),
            }
        }
    };
    if line[at] == b'(' {
        let end = list(at + 1)?;
        return (line.get(end) == Some(&b')')).then_some(end + 1);
    }
    if !starts_word(line, at) {
        return None;
    }
    let end = token(at)?;
    if line.get(end) == Some(&b':') && space_or_end(end + 1) {
        return Some(end + 1);
    }
    let first_word = ["///", "//!", "//", "#", "--", ";", "*", "/*"].contains(&before.trim());
    // As the first word, alone or the first of a list: `R18.`, `R1, R12.`.
    let end = list(at)?;
    (commented && first_word && line.get(end) == Some(&b'.') && space_or_end(end + 1))
        .then_some(end + 1)
}

/// Whether `at` is inside a comment of `line`: after `//`, or on a line that starts with the mark
/// of a comment of its kind. An attribute `#[...]` is code.
fn in_comment(line: &[u8], at: usize) -> bool {
    let before = String::from_utf8_lossy(&line[..at]);
    let lead = before.trim_start();
    before.contains("//")
        || ["#", "--", ";", "*", "/*"]
            .iter()
            .any(|marker| lead.starts_with(marker) && !lead.starts_with("#["))
}

/// Whether `byte` ends a word of a phrase. A `_` does, so a phrase also reads in a test name.
fn edge(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric() || byte >= 0x80)
}

/// The phrases that stand in for a design page, a process or the people of the process, each with
/// whether a `_` may join its words, as in a test name.
const PHRASES: [(&[&str], bool); 15] = [
    (&["the", "design"], true),
    (&["the", "feature", "file"], true),
    (&["exit", "criterion"], true),
    (&["exit", "criteria"], true),
    (&["task", "list"], false),
    (&["this", "feature"], true),
    (&["storage", "layout"], true),
    (&["codex"], true),
    (&["the", "lane"], true),
    (&["the", "lanes"], true),
    (&["open", "task"], true),
    (&["open", "tasks"], true),
    (&["the", "layout", "allows"], false),
    (&["the", "layout", "mode"], false),
    (&["the", "layout's"], false),
];

/// The agents of the process, by name, wherever they stand.
const AGENTS: [&str; 9] = [
    "Zeus",
    "Athena",
    "Artemis",
    "Argus",
    "Hermes",
    "backend-dev",
    "console-dev",
    "backend-lead",
    "console-lead",
];

/// The agents whose names are words of data too, which count in a comment alone.
const AGENTS_IN_COMMENTS: [&str; 2] = ["Apollo", "Iris"];

/// The words after "the design" that name the design docs as a whole, the other repository, which
/// a sentence may name: "the design docs", "the design tree".
const WHOLE_DESIGN: [&str; 2] = ["docs", "tree"];

/// A phrase that stands in for a design page or names the process, from `at`: "the design" (but not
/// "the design docs" or "the design tree"), "the feature file", "exit criterion", "task list",
/// "this feature", "storage layout", "Codex", "the lane", "open task" and "the layout" that allows
/// or gives a mode, and the name of an agent of the process. The first letter of each word of a
/// phrase may be a capital, and an agent is named as it is written. The end of the match.
fn phrase(line: &[u8], at: usize) -> Option<usize> {
    if at > 0 && !edge(line[at - 1]) {
        return None;
    }
    // `word` at `from`, its first letter in either case: the end of it.
    let word = |from: usize, word: &str| -> Option<usize> {
        let end = from + word.len();
        let found = line.get(from..end)?;
        let (first, rest) = word.as_bytes().split_first()?;
        (found[0].eq_ignore_ascii_case(first) && &found[1..] == rest).then_some(end)
    };
    let ends = |end: usize| line.get(end).is_none_or(|b| edge(*b));
    let named = |name: &str| {
        let end = at + name.len();
        (line.get(at..end) == Some(name.as_bytes()) && ends(end)).then_some(end)
    };
    if let Some(end) = AGENTS.iter().find_map(|name| named(name)) {
        return Some(end);
    }
    if in_comment(line, at)
        && let Some(end) = AGENTS_IN_COMMENTS.iter().find_map(|name| named(name))
    {
        return Some(end);
    }
    for (words, joined) in PHRASES {
        let mut end = at;
        let mut whole = true;
        for (index, part) in words.iter().enumerate() {
            if index > 0 {
                match line.get(end) {
                    Some(b' ') => end += 1,
                    Some(b'_') if joined => end += 1,
                    _ => {
                        whole = false;
                        break;
                    }
                }
            }
            match word(end, part) {
                Some(after) => end = after,
                None => {
                    whole = false;
                    break;
                }
            }
        }
        if !whole || !ends(end) {
            continue;
        }
        let names_the_whole = words == ["the", "design"]
            && matches!(line.get(end), Some(b' ' | b'_'))
            && WHOLE_DESIGN
                .iter()
                .any(|after| word(end + 1, after).is_some_and(ends));
        if !names_the_whole {
            return Some(end);
        }
    }
    None
}

/// A label of a list of the process, from `at`: "gap D5", "open item O3", or "q9 of v1". The end
/// of the match.
fn process_label(line: &[u8], at: usize) -> Option<usize> {
    if at > 0 && !edge(line[at - 1]) {
        return None;
    }
    let ends = |end: usize| line.get(end).is_none_or(|b| edge(*b));
    // A capital and digits from `from`: the end of them.
    let named = |from: usize| -> Option<usize> {
        let count = digits(line, from + 1);
        (line.get(from)?.is_ascii_uppercase() && count > 0).then_some(from + 1 + count)
    };
    for lead in ["gap ", "Gap ", "open item ", "Open item "] {
        if line[at..].starts_with(lead.as_bytes())
            && let Some(end) = named(at + lead.len())
            && ends(end)
        {
            return Some(end);
        }
    }
    // A question of a version of a plan: `q9 of v1`.
    let count = digits(line, at + 1);
    let after = at + 1 + count;
    if line[at].is_ascii_alphabetic()
        && count > 0
        && line[after..].starts_with(b" of v")
        && digits(line, after + " of v".len()) > 0
    {
        let end = after + " of v".len() + digits(line, after + " of v".len());
        return ends(end).then_some(end);
    }
    None
}

/// A quoted heading in a comment, from `at`: in brackets, such as `("What blocks a sweep")`, or after
/// "of" or "in", such as `in the order of "The work"`. Two words or more, the first with a capital,
/// and most of the rest with a small letter or a code span, as a heading of a page is written. A
/// label of one word, such as `("Save")`, passes, and so does a name with a capital in each word,
/// a text that the server or the console shows, and a heading of the manual. The end of the match.
fn quoted_heading(line: &[u8], at: usize) -> Option<usize> {
    let open = if line[at..].starts_with(b"(\"") {
        at + 1
    } else if starts_word(line, at)
        && (line[at..].starts_with(b"of \"") || line[at..].starts_with(b"in \""))
    {
        at + 3
    } else {
        return None;
    };
    if !line.get(open + 1)?.is_ascii_uppercase() || !in_comment(line, at) {
        return None;
    }
    let length = line[open + 1..].iter().position(|b| *b == b'"')?;
    let text = &line[open + 1..open + 1 + length];
    let mut end = open + 1 + length + 1;
    if line[at] == b'(' {
        if line.get(end) != Some(&b')') {
            return None;
        }
        end += 1;
    }
    let words: Vec<&[u8]> = text
        .split(|b| *b == b' ')
        .filter(|part| !part.is_empty())
        .collect();
    let small = words[1..]
        .iter()
        .filter(|word| word[0].is_ascii_lowercase() || word[0] == b'`')
        .count();
    let heading = words.len() >= 2 && 2 * small > words.len() - 1;
    let shown = std::str::from_utf8(text).is_ok_and(|text| shown_texts().contains(text));
    (heading && !shown).then_some(end)
}

/// The texts that a quote in a comment may name: each string of the code of the server outside a
/// comment, each text of the console in `common.json`, and each heading of the manual. This file is
/// left out, so a sample here passes only where the tree holds its text.
fn shown_texts() -> &'static std::collections::HashSet<String> {
    static TEXTS: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    TEXTS.get_or_init(|| {
        let top = root();
        let mut texts = std::collections::HashSet::new();
        texts.extend(across_files(scanned(), |path| {
            let Ok(source) = fs::read_to_string(top.join(path)) else {
                return Vec::new();
            };
            source
                .lines()
                .filter(|line| comment_text(line).is_none())
                .flat_map(quoted)
                .collect()
        }));
        let locales = top.join("console/i18n/locales");
        for entry in fs::read_dir(&locales).into_iter().flatten().flatten() {
            if let Ok(text) = fs::read_to_string(entry.path().join("common.json")) {
                texts.extend(text.lines().flat_map(quoted));
            }
        }
        let mut pages = vec![top.join("docs")];
        while let Some(folder) = pages.pop() {
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pages.push(path);
                } else if path.extension().is_some_and(|kind| kind == "md")
                    && let Ok(page) = fs::read_to_string(&path)
                {
                    texts.extend(
                        page.lines()
                            .filter_map(|line| line.strip_prefix('#'))
                            .map(|heading| heading.trim_start_matches('#').trim().to_string()),
                    );
                }
            }
        }
        texts
    })
}

/// Each text between two quotes of `line`, a backslash escaping the next character.
fn quoted(line: &str) -> Vec<String> {
    let mut texts = Vec::new();
    let mut current: Option<String> = None;
    let mut escaped = false;
    for character in line.chars() {
        match (&mut current, character) {
            (Some(text), _) if escaped => {
                text.push(character);
                escaped = false;
            }
            (Some(_), '\\') => escaped = true,
            (Some(text), '"') => {
                texts.push(std::mem::take(text));
                current = None;
            }
            (Some(text), _) => text.push(character),
            (None, '"') => current = Some(String::new()),
            (None, _) => {}
        }
    }
    texts
}

/// The mark of a comment line with its indentation, and the text after the mark: `///`, `//!`,
/// `//`, `#` (not an attribute) or `*`. `None` for a line of code.
fn comment_text(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    ["///", "//!", "//", "#", "*"].iter().find_map(|mark| {
        let rest = trimmed.strip_prefix(mark)?;
        (!(mark == &"#" && rest.starts_with('[')))
            .then(|| (&line[..indent + mark.len()], rest.trim()))
    })
}

/// The quoted headings and the phrases that a comment wraps over two lines, which no line holds
/// whole: each as the index of the line where it starts and its text. The lines of one paragraph
/// share a mark and its indentation, and a line with no text ends a paragraph.
fn wrapped(lines: &[String]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut first = 0;
    while first < lines.len() {
        let Some((mark, _)) = comment_text(&lines[first]) else {
            first += 1;
            continue;
        };
        // The paragraph from `first`, joined after a mark of a comment, with the offset of each
        // line in the joined text.
        let mut joined = String::from("// ");
        let mut starts = Vec::new();
        let mut last = first;
        while let Some((other, text)) = lines.get(last).and_then(|line| comment_text(line))
            && other == mark
            && !text.is_empty()
        {
            if last > first {
                joined.push(' ');
            }
            starts.push(joined.len());
            joined.push_str(text);
            last += 1;
        }
        let line_of = |offset: usize| starts.iter().rposition(|start| *start <= offset);
        let bytes = joined.as_bytes();
        for at in 3..bytes.len() {
            let Some(end) = phrase(bytes, at).or_else(|| quoted_heading(bytes, at)) else {
                continue;
            };
            if let (Some(from), Some(to)) = (line_of(at), line_of(end - 1))
                && from != to
            {
                found.push((first + from, joined[at..end].to_string()));
            }
        }
        first = last.max(first + 1);
    }
    found
}

/// The first pointer in `line`, if it holds one.
fn pointer(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    (0..bytes.len()).find_map(|at| {
        let end = docs_name(bytes, at)
            .or_else(|| plan_name(bytes, at))
            .or_else(|| finding(bytes, at))
            .or_else(|| label(bytes, at))
            .or_else(|| phrase(bytes, at))
            .or_else(|| process_label(bytes, at))
            .or_else(|| quoted_heading(bytes, at))?;
        line.get(at..end)
    })
}

/// Each line of `source` that holds a pointer, as "<file>:<line>: <pointer>", and each that starts
/// a pointer that a comment wraps over two lines.
fn pointers(path: &str, source: &str) -> Vec<String> {
    let lines: Vec<String> = source
        .lines()
        .map(|line| {
            ALLOWED
                .iter()
                .filter(|(file, ..)| *file == path)
                .fold(line.to_string(), |line, (_, text, _)| {
                    line.replace(text, "")
                })
        })
        .collect();
    let mut found: Vec<(usize, String)> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| pointer(line).map(|found| (index, found.to_string())))
        .collect();
    found.extend(wrapped(&lines));
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|(index, found)| format!("{path}:{}: {found}", index + 1))
        .collect()
}

/// Every source file of the server that the scan reads. The list is read once and shared by every
/// test of this file, so the tests do not list and sort the tree again each.
fn scanned() -> &'static [String] {
    static FILES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    FILES.get_or_init(|| {
        let top = root();
        let mut found = tracked(&top).unwrap_or_else(|| {
            let mut walked = Vec::new();
            source_files(&top, &top, &mut walked);
            walked
        });
        found.sort();
        found.into_iter().filter(|path| path != SELF).collect()
    })
}

/// The results of `read` over `files`, in the order of `files`. The files go to a few threads, so
/// the scan of a big tree does not run on one core.
fn across_files<T: Send>(files: &[String], read: impl Fn(&String) -> Vec<T> + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get().min(8));
    let size = files.len().div_ceil(threads).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(size)
            .map(|chunk| {
                let read = &read;
                scope.spawn(move || chunk.iter().flat_map(read).collect::<Vec<T>>())
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("a scan thread does not panic"))
            .collect()
    })
}

#[test]
fn no_source_file_of_the_server_points_at_the_design_docs() {
    let top = root();
    let files = scanned();
    for path in [
        "Cargo.toml",
        "clippy.toml",
        "xtask/src/dev.rs",
        ".dockerignore",
        ".github/workflows/ci.yml",
        ".github/release.yml",
        "packaging/Dockerfile",
        "packaging/release/Release.Dockerfile",
        "tools/bench/run.sh",
        "tools/bench/queries.py",
        "crates/state/fuzz/.gitignore",
        "crates/query-log/src/lib.rs",
        "crates/api/src/reference.rs",
        "tadoru/src/main.rs",
        "packaging/tadoru.service",
        "tools/differential/zones/example-test/records.zone",
        "crates/cert-files/testdata/pkcs12/write.c",
        "tools/differential/questions.txt",
    ] {
        assert!(
            files.iter().any(|file| file == path),
            "the scan does not read {path}"
        );
    }
    let found: Vec<String> = across_files(files, |path| {
        let source =
            fs::read_to_string(top.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"));
        pointers(path, &source)
    });
    assert!(
        found.is_empty(),
        "name the rule in words, with no docs path, decision record, decision, phase, task, review ID, \
         quoted heading or stand-in for the design ({} lines):\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn the_scan_leaves_out_the_build_the_console_the_manual_and_the_fuzz_data() {
    let files = scanned();
    assert!(!files.is_empty());
    for path in files {
        assert!(
            !path.split('/').any(|part| SKIPPED_NAMES.contains(&part)),
            "{path}"
        );
        assert!(
            !SKIPPED_TOP
                .iter()
                .any(|top| path.starts_with(&format!("{top}/"))),
            "{path}"
        );
        assert!(
            !FUZZ_DATA
                .iter()
                .any(|data| path.contains(&format!("/fuzz/{data}/"))),
            "{path}"
        );
    }
    assert!(!files.iter().any(|file| file == SELF));
    // Each file of the allowed text still holds its text, so the list does not outlive its reason.
    for (path, text, _) in ALLOWED {
        let source = fs::read_to_string(root().join(path)).unwrap();
        assert!(
            source.contains(text),
            "{path} no longer holds the allowed text"
        );
    }
}

#[test]
fn the_scan_finds_each_kind_of_pointer() {
    for (line, found) in [
        ("// See tadoru-docs/server/README.md.", "tadoru-docs"),
        (
            "// The page is in docs/07-parity/03-blocklists.md.",
            "docs/07-",
        ),
        (
            "// The words of 03-design-system.md, \"Color\".",
            "03-design-system.md",
        ),
        (
            "// (`07-dnssec-validation/02-signature-validation.md`)",
            "07-dnssec-validation",
        ),
        (
            "# The tables of 11-console-parity hold the words.",
            "11-console-parity",
        ),
        ("// A new row of server-requests.md.", "server-requests.md"),
        (
            "// The gap of admin-portal-gaps.md.",
            "admin-portal-gaps.md",
        ),
        ("// The maintainer chose it (decision 241).", "decision 241"),
        (
            "/// Decision 190: the first write records its row.",
            "Decision 190",
        ),
        ("// The limit of point 6 (point 6).", "(point 6"),
        ("// The words of phase 05 come later.", "phase 05"),
        ("// The page of the Blocklists of Phase 07.", "Phase 07"),
        ("// 07.01 task 15: the help of the update check.", "task 15"),
        ("// Tasks 11c and 13 write them.", "Tasks 11c"),
        ("// A server before 11.02 sends no key.", "before 11.02"),
        ("//! The ledger batch at the store (task L2d2a).", "L2d2a"),
        ("//! The matrix of L1a1 held for the first prune.", "L1a1"),
        (
            "// It names the store (Q7 of the plan of the binding).",
            "Q7 of the plan",
        ),
        ("// A restore refuses it (C-002 of r-b14).", "C-002"),
        ("// Found in r-b14.", "r-b14"),
        (
            "// The aim of the fold (the maintainer's decision 690).",
            "decision 690",
        ),
        ("// F188 moves the callers.", "F188"),
        ("// DC-A-001: the review found it.", "DC-A-001"),
        ("// UL-A-001R and CA-A2-002.", "UL-A-001R"),
        ("// A-QL-001 and A-QL2-001.", "A-QL-001"),
        ("// meanwhile (review R-RET3-001).", "R-RET3-001"),
        ("// keeps the frame (R-B14A-C01).", "R-B14A-C01"),
        ("// the gaps that pruning leaves (QS-C01).", "QS-C01"),
        ("// which freed one page (review CA-02).", "CA-02"),
        (
            "/// RW-R3-002. A row that another process commits.",
            "RW-R3-002",
        ),
        ("// The same reads (review DI-K01).", "DI-K01"),
        ("// A cut of a schema (R-14B-001).", "R-14B-001"),
        (
            "// The audit of the server, SEC-1, ARCH-2 and PERF-6.",
            "SEC-1",
        ),
        ("// The card has no note of it (review RC-002).", "RC-002"),
        ("    \"the log line keeps the rows (RVC-001)\"", "RVC-001"),
        ("// never github.sha (G2).", "(G2)"),
        (
            "        description: \"W4: on attempt 1, fail on purpose\"",
            "W4:",
        ),
        ("/// R18. A store that another process replaces.", "R18."),
        ("/// R5c. The copy stays.", "R5c."),
        ("    // Break B4: a writer that keeps the stamp.", "B4:"),
        ("// (task 8a5e of the zone types)", "task 8a5e"),
        ("/// A file of the place (task 17e1).", "task 17e1"),
        ("//! Tests of the quotas (task 2c1b).", "task 2c1b"),
        ("//! The rows of feature 08 of the phase.", "feature 08"),
        ("# The hooks of the ring (feature 04).", "feature 04"),
        ("// The steps L1a and L2d of the prune.", "L1a"),
        ("// The value of a step (SWA-07).", "SWA-07"),
        ("// The file at 9 is never measured (M11-05).", "M11-05"),
        ("// The files were written (RWN1-02).", "RWN1-02"),
        ("# The section of AGENTS.md says so.", "AGENTS.md"),
        ("// The question of the plan (Q3).", "(Q3)"),
        ("// The rules of the publication (G2, G4).", "(G2, G4)"),
        (
            "/// R5a, R5b, R5d. At each gate from the hold.",
            "R5a, R5b, R5d.",
        ),
        ("/// R1 and R12. Each store keeps its rows.", "R1 and R12."),
        ("// The list of the design, written by hand.", "the design"),
        ("/// The Design file holds the reason.", "The Design"),
        ("# the design left open pending a number.", "the design"),
        ("    fn the_example_of_the_design_decides() {", "the_design"),
        (
            "    fn reads_the_zone_of_the_feature_file() {",
            "the_feature_file",
        ),
        ("// As the feature file says.", "the feature file"),
        (
            "/// The phase exit criterion: a flood of names.",
            "exit criterion",
        ),
        ("//! The exit criteria of the log.", "exit criteria"),
        ("/// The task list of that file carries it.", "task list"),
        ("// IXFR in this feature.", "this feature"),
        (
            "/// The modes that the storage layout asks for.",
            "storage layout",
        ),
        ("// Found by Codex review.", "Codex"),
        ("// The sandbox of the lanes refuses it.", "the lanes"),
        ("//! The probe of the lane found it.", "the lane"),
        ("// Zeus read it on 2026-11-09.", "Zeus"),
        ("/// as the paging by `to` did (gap D5).", "gap D5"),
        ("// before the replay (open item O3).", "open item O3"),
        (
            "/// Break: a failed accept that leaks (q9 of v1).",
            "q9 of v1",
        ),
        (
            "/// What holds a record (\"What blocks a sweep\").",
            "(\"What blocks a sweep\")",
        ),
        (
            "/// takes the target in (\"The SOA follows `query_from`\").",
            "(\"The SOA follows `query_from`\")",
        ),
        (
            "    # have a design of their own (\"Limits while the repository is private\").",
            "(\"Limits while the repository is private\")",
        ),
        (
            "//! runs the parts in the order of \"The work\".",
            "of \"The work\"",
        ),
        (
            "/// The word of `state` in \"What blocks a sweep\", for the states.",
            "in \"What blocks a sweep\"",
        ),
        (
            "// The headers of an answer (\"The headers\").",
            "(\"The headers\")",
        ),
        ("// Athena found it in the review.", "Athena"),
        ("// The brief of backend-dev says so.", "backend-dev"),
        ("// Ask console-lead first.", "console-lead"),
        ("// Apollo looked it up.", "Apollo"),
        ("    # which is still an open task.", "open task"),
        (
            "/// Narrowed to what the layout allows.",
            "the layout allows",
        ),
        ("/// Each with the layout's mode.", "the layout's"),
    ] {
        assert_eq!(pointer(line), Some(found), "{line}");
    }
    // The samples of a decision record are built from `RECORD`, so that this file names none.
    for (line, found) in [
        (
            format!("// Pages stay read-only without their write route ({RECORD}-007)."),
            format!("{RECORD}-007"),
        ),
        (format!("// As {RECORD} 90 says."), format!("{RECORD} 90")),
    ] {
        assert_eq!(pointer(&line), Some(found.as_str()), "{line}");
    }
}

#[test]
fn the_scan_passes_the_facts_of_dns_and_of_the_code() {
    for line in [
        "// The parameters of an SVCB or HTTPS record (RFC 9460).",
        "// An arc of RFC 1982 serials, and RFC 2136 section 3.4.",
        "// A checksum is SHA-256 of the text in UTF-8, and a key on P-256 or P-384.",
        "  license = \"GPL-3.0-only\"",
        "      \"DNS-01\",",
        "# PBES2 with AES-256-CBC, keys under PBE-SHA1-RC2-128, a MAC of HMAC-SHA-1.",
        "    (\"SHA2-256\", 1), (\"SHA2-512\", 2), and DANE-EE SPKI SHA2-256",
        "// The server docs/server/api.md gives the route, and README.md the commands.",
        "# See docs/server/benchmarks.md.",
        "// The decision of a query, and the stop of the decision.",
        "// navigate() moves it after the click, in a task of its own.",
        "// A phase of the moon does not matter, nor a task that ended.",
        "{ key: \"ipv6hint\", value: \"::FFFF:C000:201\" }",
        "// 2026-10-19 01:40 UTC is 21:40 in New York (UTC-4 in October).",
        "    assert_eq!(name(\"192.168.20.10\"), \"guest-network\");",
        "// A device from 10.20.30.3 asks, after 10.20.31.3.",
        "// The maintainer chose this on 2026-11-17, and the license was read that day.",
        "// The rules 5 and 7 of the reader, and the point of a record.",
        "// X86-64, ISO-8859-1, ED25519, the port 5300 and the fold of 2,515 bytes.",
        concat!("    let header = \"TA", "DR\";"),
        "// A file of version 12, the migration 18, and the 42 bands of time.",
        "const HEADER: usize = 100; // 0xF188 is a mask",
        "// `./make.sh task12` writes the files of the decryption.",
        "// The steps of the plan pass, and the review found it.",
        "// The value of 12--name.md is no file name.",
        "// An A record, an AAAA record, and the label h3 of a query over H3.",
        "// The figures of Q1 of 2026, and a key on P-256 with ECDSA-P256-SHA256.",
        "// ML-KEM-768, SHAKE-256 and KECCAK-256 are no findings, nor X86-64.",
        "// The fold took from 10.25 ms to 11.60 ms, after 12.50 s.",
        "{ key: \"ipv6hint\", value: \"::FFFF:C000:201\" }",
        "// The table holds A1 and B2 of the sheet, at 10:30.",
        "#[cfg(test)]",
        "// Review found it: the first draft ran them ahead of the switch.",
        "// Found by review, and a second pass of review found the order.",
        "//! No source file points at the design docs, nor into the design tree.",
        "    fn no_page_points_into_the_design_tree() {",
        "// The designation of a resolver, and the designated answer.",
        "# a release build has none of them, with `test-support` or without.",
        "// A lane of a road, a gap of 5 seconds, an open item, and the Q of a query.",
        "// The card \"How answered\" of the console, and the text \"The journal took no change\".",
        "// The button (\"Save\") and the link (\"Turn off\").",
        "// The title (\"Multi PRO Plus\") of a list.",
        "// The console offers it in \"Add a known list\", and the parts of \"How answered\".",
        "/// Each refusal of the section in \"The expiry time of a record\" of the manual.",
        "    // Programmatic edits keep the comments and the layout somebody wrote.",
        "    let god = \"Apollo\"; let iris = \"Iris\";",
        "// The task that it opens, and a list of the tasks.",
        "            *zone = String::from(\"Not An Id\");",
        "    let pair = (\"The zone is not held\", 404);",
        "// The steps 1 to 5 of the DNS-01 challenge, which the module comment lists.",
        "// The zeus of a test, and a codec.",
        "    /// K2, stays Revoked and is no anchor.",
        "//! each control character (C0, DEL and C1) of every text is written as `\\x`.",
        "    const T0: u64 = 1_790_000_000;",
        "        let build = [built_in(&k1, Some(T0)), RData::Aaaa(V6)];",
        "const A6: RecordType = RecordType::new(38);",
        "// The challenge TLS-ALPN-01 of ACME, and ML-KEM-768.",
        "    \"AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjFFVQUTf6v58fLjwBd0YI0EzrAcQqBGCzh/RStIoO8g0NfnfL2MTJRkxoXbfDaUeVPQuYEhg37NZWAJQ9VnMVDxP/VHL496M/QZxkjf5/Efucp2gaDX6RS6CXpoY68LsvPVjR0ZSwzz1apAzvN9dlzEheX7ICJBBtuA6G3LQpzW5hOA2hzCTMjJPJ8LbqF6dsV6DoBQzgul0sGIcGOYl7OyQdXfZ57relSQageu+ipAdTTJ25AsRTAoub8ONGcLmqrAmRLKBP1dfwhYB4N7knNnulqQxA+Uk1ihz0=\",",
    ] {
        assert_eq!(pointer(line), None, "{line}");
    }
}

#[test]
fn the_scan_refuses_a_path_into_the_design_docs() {
    // The repository of the design docs, and each of its folders where it stood in `docs/`.
    let mut lines = vec![
        "// See https://github.com/bitcldr/tadoru-docs.".to_string(),
        "// See tadoru-docs/server/README.md.".to_string(),
        "// See `docs/21-a-new-folder/`.".to_string(),
        "/// [a](../../docs/99-reference/admin-portal-gaps.md)".to_string(),
    ];
    lines.extend(
        DESIGN_FOLDERS
            .iter()
            .map(|folder| format!("# See docs/{folder}/.")),
    );
    for line in lines {
        assert!(pointer(&line).is_some(), "{line}");
    }
}

/// `docs/` holds the user manual, so a source file may name each of its files and folders, by a
/// path or by the address of the page. Break: refuse `docs/` with no numbered folder after it.
#[test]
fn the_scan_passes_each_path_of_the_user_manual() {
    let top = root();
    let mut paths = vec!["docs/".to_string()];
    let mut folders = vec![top.join("docs")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).unwrap_or_else(|error| panic!("{folder:?}: {error}")) {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(&top).unwrap().to_string_lossy();
            paths.push(relative.replace('\\', "/"));
            if path.is_dir() {
                folders.push(path);
            }
        }
    }
    for page in [
        "docs/README.md",
        "docs/server/api.md",
        "docs/console/zones.md",
    ] {
        assert!(paths.iter().any(|path| path == page), "no {page}");
    }
    for path in paths {
        for line in [
            format!("// See {path}."),
            format!("/// `{path}` says so."),
            format!("# https://github.com/bitcldr/tadoru/blob/main/{path}"),
            format!("    .join(\"../../{path}\");"),
        ] {
            assert_eq!(pointer(&line), None, "{line}");
        }
    }
}

#[test]
fn a_pointer_names_its_file_and_its_line() {
    assert_eq!(
        pointers(
            "crates/x/src/lib.rs",
            &format!("const A: u8 = 1;\n// Read-only ({RECORD}-007).\n")
        ),
        [format!("crates/x/src/lib.rs:2: {RECORD}-007")]
    );
    assert_eq!(
        pointers(
            ".github/workflows/x.yml",
            "jobs:\n  # (task 12, review WP-K-002)\n"
        ),
        [".github/workflows/x.yml:2: task 12"]
    );
    // A heading or a phrase that a comment wraps over two lines counts at the line where it
    // starts, and a line with no text ends the paragraph.
    assert_eq!(
        pointers(
            "crates/x/src/lib.rs",
            "/// The word of `state` in \"What blocks a\n/// sweep\", and the\n/// design names it.\n"
        ),
        [
            "crates/x/src/lib.rs:1: in \"What blocks a sweep\"",
            "crates/x/src/lib.rs:2: the design",
        ]
    );
    assert!(
        pointers(
            "crates/x/src/lib.rs",
            "// It ends in the\n//\n// design docs.\n"
        )
        .is_empty()
    );
    assert!(pointers("crates/x/src/lib.rs", "// It ends in the\n\n// design.\n").is_empty());
}

#[test]
fn allowed_text_passes_only_in_its_own_file() {
    let (file, text, _) = ALLOWED
        .into_iter()
        .find(|(file, ..)| *file == "crates/core/src/task_ended.rs")
        .unwrap();
    let line = format!("        \"{text}; its message is on standard error\"");
    assert!(pointers(file, &line).is_empty());
    assert_eq!(
        pointers("crates/x/src/lib.rs", &line),
        ["crates/x/src/lib.rs:1: task 42"]
    );
    let more = format!("{line} ({RECORD}-341)");
    assert_eq!(pointers(file, &more), [format!("{file}:1: {RECORD}-341")]);
}

#[test]
fn the_scan_keeps_the_source_files_and_leaves_out_the_rest() {
    for path in [
        "Cargo.toml",
        "crates/state/src/lib.rs",
        "crates/state/fuzz/fuzz_targets/archive_head.rs",
        "crates/state/fuzz/.gitignore",
        ".github/workflows/ci.yml",
        "packaging/release/Release.Dockerfile",
        "tools/bench/queries.py",
        "xtask/src/dev.rs",
        "packaging/tadoru.service",
        "tools/differential/zones/example-test/records.zone",
        "crates/cert-files/testdata/pkcs12/write.c",
        "tools/differential/questions.txt",
    ] {
        assert!(kept(path), "{path}");
    }
    for path in [
        "README.md",
        "crates/state/fuzz/seeds/archive_head/one.rs",
        "crates/state/fuzz/corpus/archive_head/a.toml",
        "target/debug/build/x/out/a.rs",
        "crates/query-log/fuzz/target/a.rs",
        "console/vite.config.ts",
        "console/scripts/a.sh",
        "docs/server/a.toml",
        "xtask/tests/oci/good.tar",
    ] {
        assert!(!kept(path), "{path}");
    }
    // In a git checkout the scan reads the tracked files alone: each file that it reads is one
    // that git lists, so a scratch file cannot fail it.
    let top = root();
    if let Some(listed) = tracked(&top) {
        let mut walked = Vec::new();
        source_files(&top, &top, &mut walked);
        assert!(listed.iter().all(|path| walked.contains(path)));
        let mut read: Vec<String> = listed.into_iter().filter(|path| path != SELF).collect();
        read.sort();
        assert_eq!(scanned(), read.as_slice());
    }
}
