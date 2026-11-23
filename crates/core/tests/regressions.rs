//! The seeds of the fuzz target `presented_parse`, written and replayed here, the replay of its
//! regressions, and the cases that the oracle must tell apart.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use tadoru_core::Presented;

#[path = "support/presented_parse.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("presented_parse")
}

/// Every input file of `dir`, in a stable order. The README is not an input.
fn inputs(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        if !path.is_file()
            || name.starts_with('.')
            || path.extension().is_some_and(|extension| extension == "md")
        {
            continue;
        }
        found.push((name, std::fs::read(&path).expect("an input file")));
    }
    found.sort();
    found
}

/// The input of a text as the cookie reader gets it, with no trim.
fn cookie(text: &str) -> Vec<u8> {
    let mut data = vec![0];
    data.extend_from_slice(text.as_bytes());
    data
}

/// The input of a text as the bearer reader gets it, trimmed first.
fn bearer(text: &str) -> Vec<u8> {
    let mut data = cookie(text);
    data[0] = 1;
    data
}

/// A seed: its name, its octets, and the id and the secret that it must read to, or `None` for a
/// refusal.
type Seed = (&'static str, Vec<u8>, Option<(String, &'static str)>);

fn seeds() -> Vec<Seed> {
    let longest = "a".repeat(64);
    let too_long = "a".repeat(65);
    let issued = "0123456789ab.Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4";
    let some = |id: &str, secret: &'static str| Some((id.to_owned(), secret));
    vec![
        (
            "issued",
            cookie(issued),
            some(
                "0123456789ab",
                "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4",
            ),
        ),
        (
            "bearer-blanks",
            bearer("  0123456789ab.secret \t"),
            some("0123456789ab", "secret"),
        ),
        (
            "cookie-blanks",
            cookie(" 0123456789ab.secret "),
            some(" 0123456789ab", "secret "),
        ),
        (
            "dot-in-secret",
            cookie("id.sec.ret."),
            some("id", "sec.ret."),
        ),
        ("one-char-halves", cookie("a.b"), some("a", "b")),
        ("two-dots", cookie("a..b"), some("a", ".b")),
        ("no-dot", cookie("0123456789ab"), None),
        ("only-dot", cookie("."), None),
        ("empty", cookie(""), None),
        ("no-id", cookie(".secret"), None),
        ("no-secret", cookie("id."), None),
        ("bearer-no-secret", bearer("id. "), None),
        (
            "longest-id",
            cookie(&format!("{longest}.s")),
            some(&longest, "s"),
        ),
        ("id-too-long", cookie(&format!("{too_long}.s")), None),
        (
            "multibyte-id-at-the-bound",
            cookie(&format!("{}\u{e9}.s", "a".repeat(62))),
            some(&format!("{}\u{e9}", "a".repeat(62)), "s"),
        ),
        (
            "multibyte-id-past-the-bound",
            cookie(&format!("{}\u{e9}.s", "a".repeat(63))),
            None,
        ),
        (
            "multibyte-secret",
            cookie("id.\u{1f512}"),
            some("id", "\u{1f512}"),
        ),
        ("not-utf8", vec![0, b'i', b'd', b'.', 0xff], None),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and reads to what it was written for.
#[test]
fn presented_parse_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, halves) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        let read = oracle::decode(&bytes).and_then(|text| Presented::parse(&text));
        let read = read
            .as_ref()
            .map(|token| (token.id.clone(), token.secret.expose()));
        assert_eq!(read, halves, "{name}");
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

/// The second reader cuts at the first dot by bytes, refuses an empty half, and holds the id to 64
/// bytes, not to 64 characters.
#[test]
fn the_oracle_cuts_at_the_first_dot_and_bounds_the_id_in_bytes() {
    assert_eq!(oracle::expected("a.b.c"), Some(("a", "b.c")));
    assert_eq!(oracle::expected("a."), None);
    assert_eq!(oracle::expected(".b"), None);
    assert_eq!(oracle::expected("ab"), None);
    assert_eq!(
        oracle::expected(&format!("{}.s", "a".repeat(64))),
        Some((&*"a".repeat(64), "s"))
    );
    assert_eq!(oracle::expected(&format!("{}.s", "a".repeat(65))), None);
    // 32 characters of two bytes: 64 bytes, so it is read; 33 is not.
    assert!(oracle::expected(&format!("{}.s", "\u{e9}".repeat(32))).is_some());
    assert_eq!(
        oracle::expected(&format!("{}.s", "\u{e9}".repeat(33))),
        None
    );
}

/// A token that this server issued reads back to its own halves, whatever the secret holds.
#[test]
fn an_issued_token_reads_to_its_halves() {
    for _ in 0..50 {
        let (made, whole) = Presented::generate();
        let mut data = vec![0];
        data.extend_from_slice(whole.expose().as_bytes());
        oracle::check(&data).expect("the oracle holds");
        let read = Presented::parse(whole.expose()).expect("a token");
        assert_eq!(read.id, made.id);
        assert_eq!(read.secret, made.secret);
    }
}

/// Every file under `regressions/presented_parse/` holds the oracle. The target has found no
/// crash, so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_presented_parse_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        if let Err(error) = oracle::check(&bytes) {
            panic!("{name}: {error}");
        }
    }
}
