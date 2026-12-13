//! The names that an archive can hold under `telemetry/`: a property test of paths made from the
//! parts of the names of the tree, against a model of the names.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{Kind, kind_of};

/// The parts that the paths of the test are made of: the names of the tree, the end of a file in
/// its write, the side files of the part, and the prefixes of the staging folders.
const PARTS: &[&str] = &[
    "telemetry",
    "Telemetry",
    "log",
    "rollups",
    "set-aside",
    "2026",
    "12",
    "03",
    "1",
    "007.seg",
    "0007.seg",
    "007.seg.new",
    "2026-12.rollup",
    "2026-12.rollup.new",
    "2026-13.rollup",
    "redaction.pending",
    "redaction.pending.new",
    "state.sqlite",
    "state.sqlite-wal",
    "state.sqlite-shm",
    "state.sqlite.make",
    "rollups.lock",
    ".restore-stage-x",
    ".tadoru-backup-x",
    "x",
    "",
    "..",
];

/// The kind of `path` by the model: the three kinds of file, each at its one place, and nothing
/// else. The file of the part of an earlier build is none of them.
fn model(path: &str) -> Option<Kind> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts[..] {
        ["telemetry", "redaction.pending"] => Some(Kind::Job),
        ["telemetry", "rollups", "2026-12.rollup"] => Some(Kind::Month),
        [
            "telemetry",
            "log",
            "2026",
            "12" | "03",
            "12" | "03",
            "007.seg",
        ] => Some(Kind::Segment),
        _ => None,
    }
}

/// A path passes exactly where the model says, for 20,000 paths of random parts, and for each name
/// of the model itself. Break: take a name that ends in `.new`.
#[test]
fn a_path_passes_exactly_where_the_model_says() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let pick = |n: u64| PARTS[usize::try_from(n % PARTS.len() as u64).unwrap()];
    let mut paths: Vec<String> = vec![
        "telemetry/redaction.pending".to_owned(),
        "telemetry/state.sqlite".to_owned(),
        "telemetry/rollups/2026-12.rollup".to_owned(),
        "telemetry/log/2026/12/03/007.seg".to_owned(),
    ];
    for _ in 0..20_000 {
        let len = 1 + next() % 6;
        // Most paths start at the tree, so that the deeper rules meet them.
        let mut parts: Vec<&str> = match next() % 4 {
            0 => Vec::new(),
            _ => vec!["telemetry"],
        };
        if parts.len() == 1 && next() % 2 == 0 {
            parts.push(["log", "rollups"][usize::from(next() % 2 == 0)]);
        }
        for _ in 0..len {
            parts.push(pick(next()));
        }
        paths.push(parts.join("/"));
    }
    let mut passed = 0;
    for path in &paths {
        assert_eq!(kind_of(path), model(path), "{path}");
        passed += usize::from(model(path).is_some());
    }
    assert!(passed >= 3, "the paths meet the names that pass");
    for path in [
        "telemetry/log/2026/12/03/007.seg.new",
        "telemetry/rollups/2026-12.rollup.new",
        "telemetry/redaction.pending.new",
        "telemetry/state.sqlite",
        "telemetry/state.sqlite-wal",
        "telemetry/state.sqlite.make",
        "telemetry/rollups.lock",
        "telemetry/set-aside/x",
        "Telemetry/rollups/2026-12.rollup",
        ".restore-stage-x/telemetry/state.sqlite",
        ".tadoru-backup-x/telemetry/state.sqlite",
        "telemetry/x",
        "telemetry/rollups/2026-13.rollup",
    ] {
        assert_eq!(kind_of(path), None, "{path}");
    }
}
