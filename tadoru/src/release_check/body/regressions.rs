//! The seeds of the fuzz target `feed_page`, and every input that it ever failed on, replayed
//! under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so that a new crash file joins by
//! being copied in. The first files of `fuzz/regressions/feed_page` were written by hand, from
//! the rules of the reader, and not found by the fuzzer.

use std::path::{Path, PathBuf};

use super::oracle;
use super::{DEPTH_MAX, PER_PAGE};

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("feed_page")
}

/// Every input file of `dir`, in a stable order. A directory that quietly reads nothing tests
/// nothing, so an unreadable or empty one fails.
fn inputs(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        let name = path.file_name().expect("a file name").to_string_lossy();
        if !path.is_file() || name.starts_with('.') {
            continue;
        }
        found.push((
            name.into_owned(),
            std::fs::read(&path).expect("an input file"),
        ));
    }
    found.sort();
    assert!(!found.is_empty(), "{} holds no input", dir.display());
    found
}

/// What the reader must give for a seed.
enum Gives {
    /// The versions of the releases, in order.
    Versions(&'static [&'static str]),
    /// A refusal.
    Refused,
}

/// A page of `count` elements that each read, newest first, `v1.<n>.0`.
fn elements(count: usize) -> String {
    let list: Vec<String> = (0..count)
        .map(|n| format!(r#"{{"tag_name":"v1.{n}.0","draft":false,"prerelease":false}}"#))
        .collect();
    format!("[{}]", list.join(","))
}

/// `depth` arrays inside each other, with nothing in the innermost.
fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

/// The seeds: a small body for each branch of the reader.
fn seeds() -> Vec<(&'static str, String, Gives)> {
    use Gives::{Refused, Versions};
    // The first element of a page of the shape of GitHub: notes, assets, and the uploader of each.
    let real = r#"[{"url":"https://api.github.com/repos/bitcldr/tadoru/releases/1","id":1,
        "tag_name":"v1.2.0","draft":false,"prerelease":false,"published_at":"2026-01-01T00:00:00Z",
        "name":"1.2.0","body":"Notes with \"quotes\", a \\ and é.","assets":[{"id":2,
        "name":"tadoru.tar.gz","size":1,"uploader":{"login":"bot","id":3,"site_admin":false}}]}]"#;
    vec![
        ("empty-array", "[]".into(), Versions(&[])),
        ("real-page", real.into(), Versions(&["1.2.0"])),
        (
            "two-releases",
            r#"[{"tag_name":"v1.3.0-rc.1","draft":false,"prerelease":true},
                {"tag_name":"v1.2.0","draft":false,"prerelease":false}]"#
                .into(),
            Versions(&["1.3.0-rc.1", "1.2.0"]),
        ),
        (
            "draft-alone",
            r#"[{"tag_name":"v1.0.0","draft":true,"prerelease":false}]"#.into(),
            Versions(&["1.0.0"]),
        ),
        (
            "prerelease-alone",
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":true}]"#.into(),
            Versions(&["1.0.0"]),
        ),
        (
            "tag-of-another-grammar",
            r#"[{"tag_name":"1.0.0","draft":false,"prerelease":false},
                {"tag_name":"v1.0.0+build","draft":false,"prerelease":false},
                {"tag_name":"v01.0.0","draft":false,"prerelease":false}]"#
                .into(),
            Versions(&[]),
        ),
        (
            "missing-and-wrong-types",
            r#"[{"tag_name":"v1.0.0","draft":false},
                {"tag_name":5,"draft":false,"prerelease":false},
                {"tag_name":"v1.1.0","draft":"no","prerelease":false},
                {"tag_name":null,"draft":false,"prerelease":false},
                17, "text", null, [], true]"#
                .into(),
            Versions(&[]),
        ),
        (
            "member-twice",
            r#"[{"tag_name":"v1.0.0","tag_name":"v1.1.0","draft":false,"prerelease":false},
                {"tag_name":"v1.2.0","draft":false,"prerelease":false,"url":1,"url":2}]"#
                .into(),
            Versions(&["1.2.0"]),
        ),
        (
            "escaped-key",
            r#"[{"tag\u005fname":"v1.0.0","draft":false,"prerelease":false}]"#.into(),
            Versions(&["1.0.0"]),
        ),
        (
            "number-out-of-range-unread",
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"size":1e400}]"#.into(),
            Versions(&["1.0.0"]),
        ),
        (
            "number-out-of-range-read",
            r#"[{"tag_name":"v1.0.0","draft":1e400,"prerelease":false}]"#.into(),
            Versions(&[]),
        ),
        ("whitespace-around", " \n[ ]\t\r\n".into(), Versions(&[])),
        (
            "thirty-elements",
            elements(PER_PAGE),
            Versions(&[
                "1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "1.8.0",
                "1.9.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0",
                "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.22.0", "1.23.0", "1.24.0",
                "1.25.0", "1.26.0", "1.27.0", "1.28.0", "1.29.0",
            ]),
        ),
        ("thirty-one-elements", elements(PER_PAGE + 1), Refused),
        (
            "nested-at-the-bound",
            format!(
                r#"[{{"tag_name":"v1.0.0","draft":false,"prerelease":false,"x":{}}}]"#,
                nested(DEPTH_MAX - 2)
            ),
            Versions(&["1.0.0"]),
        ),
        (
            "nested-past-the-bound",
            format!(
                r#"[{{"tag_name":"v1.0.0","draft":false,"prerelease":false,"x":{}}}]"#,
                nested(DEPTH_MAX - 1)
            ),
            Refused,
        ),
        (
            "unread-lone-surrogate",
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"body":"\ud800"}]"#.into(),
            Versions(&["1.0.0"]),
        ),
        (
            "nested-past-the-bound-huge-number",
            format!(
                r#"[{{"tag_name":"v1.0.0","draft":false,"prerelease":false,"x":{}1e400{}}}]"#,
                "[".repeat(DEPTH_MAX - 1),
                "]".repeat(DEPTH_MAX - 1)
            ),
            Refused,
        ),
        ("object", r#"{"tag_name":"v1.0.0"}"#.into(), Refused),
        ("null", "null".into(), Refused),
        ("not-json", "<html>rate limited</html>".into(), Refused),
        ("early-end", r#"[{"tag_name":"v1.0.0""#.into(), Refused),
        ("trailing-bytes", "[] []".into(), Refused),
        ("empty", String::new(), Refused),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files, which the target reads alike. Each gives the answer it was written for.
#[test]
fn seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, text, gives) in seeds() {
        let found =
            oracle::check(text.as_bytes()).unwrap_or_else(|error| panic!("{name}: {error}"));
        match (gives, found) {
            (Gives::Versions(wanted), Some(found)) => assert_eq!(found, wanted, "{name}"),
            (Gives::Refused, None) => {}
            (_, found) => panic!("{name}: gave {found:?}"),
        }
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &text).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok().as_deref(),
            Some(text.as_bytes()),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru seeds"
        );
    }
}

/// Every recorded input holds the rules of the target, so a fixed failure stays fixed between
/// fuzz runs. The directory must hold at least one input, and so must the seeds.
#[test]
fn every_regression_holds() {
    for kind in ["regressions", "seeds"] {
        for (name, bytes) in inputs(&fuzz_dir(kind)) {
            // A broken rule panics or fails, after the name of its file.
            oracle::check(&bytes).unwrap_or_else(|error| panic!("{kind}/{name}: {error}"));
        }
    }
}

/// The input of a regression file, and the answer that its name says.
fn regression(name: &str) -> Vec<u8> {
    std::fs::read(fuzz_dir("regressions").join(name))
        .unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// A body nested one past the bound is refused as too deep, whose message holds no byte of it.
#[test]
fn a_body_one_level_too_deep_is_refused() {
    let bytes = regression("deep-33");
    assert_eq!(bytes, nested(DEPTH_MAX + 1).into_bytes());
    let failure = super::page(&bytes).unwrap_err();
    assert_eq!(failure.message(), "the body nests more than 32 deep");
    assert_eq!(oracle::check(&bytes), Ok(None));
}

/// A number out of range in a member that the check never reads is no failure, and the same number
/// in a member that it reads leaves the entry skipped, with the rest of the page read.
#[test]
fn a_number_out_of_range_costs_the_entry_that_reads_it_alone() {
    let bytes = regression("number-out-of-range");
    let read = super::page(&bytes).unwrap();
    assert_eq!(read.elements, 2);
    assert_eq!(read.releases.len(), 1);
    assert_eq!(read.releases[0].version().to_string(), "1.0.0");
    assert_eq!(oracle::check(&bytes), Ok(Some(vec!["1.0.0".to_owned()])));
}

/// A member that comes twice, in the spelling of its key or not, skips its entry.
#[test]
fn a_member_that_comes_twice_in_any_spelling_skips_its_entry() {
    let bytes = regression("member-twice-escaped");
    let read = super::page(&bytes).unwrap();
    assert_eq!(read.elements, 2);
    assert_eq!(read.releases.len(), 1);
    assert_eq!(read.releases[0].version().to_string(), "1.1.0");
    assert_eq!(oracle::check(&bytes), Ok(Some(vec!["1.1.0".to_owned()])));
}

/// A page with one element more than the bound is refused, and the reader counts the elements it
/// does not keep.
#[test]
fn an_element_past_the_bound_is_counted_and_refused() {
    let bytes = regression("thirty-one-elements");
    let failure = super::page(&bytes).unwrap_err();
    assert_eq!(
        failure.message(),
        "the page holds 31 elements, and a page of the feed holds at most 30"
    );
    assert_eq!(oracle::check(&bytes), Ok(None));
}

/// The oracle can fail: it refuses a failure of another reason, and a message that quotes the
/// input, so a rule of it cannot pass in silence.
#[test]
fn the_oracle_refuses_what_it_must() {
    use super::Reason;
    let good = "the body is not a JSON array: a syntax error at line 1, column 2";
    assert_eq!(oracle::refusal(Reason::Body, good), Ok(()));
    assert!(oracle::refusal(Reason::Status, good).is_err());
    for quoted in [
        "the body is not a JSON array: expected `,` or `]` at line 1, column 2",
        "the body is not a JSON array: a syntax error at line 1, column 2 near <html>",
        "the body is not a JSON array: a syntax error at line x, column 2",
        "the page holds many elements, and a page of the feed holds at most 30",
    ] {
        assert!(oracle::refusal(Reason::Body, quoted).is_err(), "{quoted}");
    }
}

/// The depth of the oracle reads a number out of range and a lone surrogate as leaves, so a body
/// that holds one is still measured.
#[test]
fn the_oracle_measures_depth_through_unreadable_values() {
    for (text, depth) in [
        ("[[1e400]]", 2),
        (r#"[["\ud800"]]"#, 2),
        (r#"[{"\ud800":[1e400]}]"#, 3),
        ("[]", 1),
        ("1", 0),
    ] {
        assert_eq!(oracle::depth(text), depth, "{text}");
    }
    // The count stops one past the bound.
    assert_eq!(oracle::depth(&nested(100)), DEPTH_MAX + 1);
}
