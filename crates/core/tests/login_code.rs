//! The seeds of the fuzz target `login_code_parse`, written and replayed here, and the replay of its
//! regressions.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

#[path = "support/login_code_parse.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("login_code_parse")
}

/// A seed: its name, its octets, and the one text of the code that it must read to, or `None` for a
/// refusal.
type Seed = (&'static str, Vec<u8>, Option<&'static str>);

fn seeds() -> Vec<Seed> {
    let blanks = |count: usize| format!("{}005924", " ".repeat(count)).into_bytes();
    let recovery = Some("k7qd-2m4x-abcd-efgh");
    vec![
        ("digits", b"005924".to_vec(), Some("005924")),
        ("digits-in-groups", b"005 924\n".to_vec(), Some("005924")),
        ("digits-too-few", b"00592".to_vec(), None),
        ("digits-too-many", b"0059245".to_vec(), None),
        ("digits-of-full-width", "\u{ff10}\u{ff11}".into(), None),
        ("recovery", b"k7qd-2m4x-abcd-efgh".to_vec(), recovery),
        (
            "recovery-in-capitals",
            b"K7QD2M4XABCDEFGH".to_vec(),
            recovery,
        ),
        (
            "recovery-with-blanks",
            b" k7qd 2m4x\tabcd-efgh".to_vec(),
            recovery,
        ),
        (
            "recovery-with-a-zero",
            b"k0qd-2m4x-abcd-efgh".to_vec(),
            None,
        ),
        (
            "recovery-with-padding",
            b"k7qd-2m4x-abcd-efg=".to_vec(),
            None,
        ),
        ("recovery-too-long", b"k7qd-2m4x-abcd-efghi".to_vec(), None),
        ("longest", blanks(58), Some("005924")),
        ("too-long", blanks(59), None),
        ("empty", Vec::new(), None),
        ("not-utf8", b"00592\xff".to_vec(), None),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and reads to what it was written for.
#[test]
fn login_code_parse_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, code) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        let read = std::str::from_utf8(&bytes).ok().and_then(oracle::read);
        assert_eq!(read.as_deref(), code, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &bytes).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru-core seeds"
        );
    }
}

/// Every file under `regressions/login_code_parse/` but its README holds the oracle.
#[test]
fn every_login_code_parse_regression_holds() {
    let entries = std::fs::read_dir(fuzz_dir("regressions")).expect("the regressions");
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        if path.extension().is_some_and(|extension| extension == "md") {
            continue;
        }
        let bytes = std::fs::read(&path).expect("an input file");
        if let Err(error) = oracle::check(&bytes) {
            panic!("{}: {error}", path.display());
        }
    }
}
