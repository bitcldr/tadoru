//! Every hostile input of the `proxy_head` and `proxy_reply` fuzz targets, replayed under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! fixture stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in. The first files were written by hand, from the rules of the reader, rather than
//! found by the fuzzer.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use outbound::Problem;
use outbound::http::{LONGEST, Read, read};

/// The oracle of the reader, the one that the unit tests and the fuzz target hold (review
/// OH-A-005). It names its items through `super`: the imports above.
#[path = "../src/http/oracle.rs"]
mod oracle;

fn regressions_dir(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join(target)
}

/// Every file, in a stable order, with every failure loud. A directory that quietly reads nothing
/// tests nothing.
fn inputs(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = regressions_dir(target);
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", dir.display()))
            .path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        assert!(!bytes.is_empty(), "{} is empty", path.display());
        found.push((file_name(&path), bytes));
    }
    assert!(
        !found.is_empty(),
        "no regression inputs in {}; an empty directory tests nothing",
        dir.display()
    );
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_else(|| panic!("{} has no file name", path.display()))
        .to_string_lossy()
        .into_owned()
}

fn fixture(name: &str) -> Vec<u8> {
    inputs("proxy_head")
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, bytes)| bytes)
        .unwrap_or_else(|| panic!("no fixture named {name}"))
}

/// A line that ends with LF alone is refused at that LF, so a head of bare line feeds never waits
/// for the bound.
#[test]
fn a_bare_line_feed_is_refused_at_once() {
    assert_eq!(
        read(&fixture("bare-line-feeds")),
        Err(Problem::HeadUnreadable { at: 15 })
    );
}

/// Found by the fuzz target: a status line that breaks at its third byte and ends with a bare LF.
/// The refusal names the third byte, as the bytes before the LF do alone.
#[test]
fn a_wrong_byte_before_a_bare_line_feed_is_named_first() {
    let input = fixture("a-wrong-byte-before-a-bare-line-feed");
    assert_eq!(read(&input), Err(Problem::HeadUnreadable { at: 2 }));
    assert_eq!(read(&input[..3]), Err(Problem::HeadUnreadable { at: 2 }));
}

/// Found by the fuzz target: a code of 000, then a byte that is not a space. The code is refused
/// at its first digit, which is 0, as the first 10 bytes do alone (review OH-001).
#[test]
fn a_code_out_of_range_is_named_at_its_first_digit() {
    let input = fixture("a-code-of-000-and-a-wrong-byte-after-it");
    assert_eq!(read(&input), Err(Problem::HeadUnreadable { at: 9 }));
    assert_eq!(read(&input[..10]), Err(Problem::HeadUnreadable { at: 9 }));
}

/// Found by the fuzz target in the round of review OH-A-001: a CR as the first byte. The CR could
/// end an empty status line, so it is refused at once, at byte 0, and not at the byte after it.
#[test]
fn a_bare_cr_that_starts_the_status_line_is_refused_at_itself() {
    let input = fixture("a-bare-cr-that-starts-the-status-line");
    assert_eq!(read(&input), Err(Problem::HeadUnreadable { at: 0 }));
    assert_eq!(read(&input[..1]), Err(Problem::HeadUnreadable { at: 0 }));
}

/// A field line that starts with a space, the obsolete folding, is refused at that space.
#[test]
fn the_obsolete_folding_is_refused() {
    assert_eq!(
        read(&fixture("obsolete-folding")),
        Err(Problem::HeadUnreadable { at: 23 })
    );
}

/// A status code of 600 is past the codes of HTTP, and is refused at its first digit (review
/// OH-001).
#[test]
fn a_status_of_600_is_refused() {
    assert_eq!(
        read(&fixture("status-600")),
        Err(Problem::HeadUnreadable { at: 9 })
    );
}

/// A code of 700 after an interim head is refused at its first digit, which is byte 34.
#[test]
fn a_code_of_700_after_an_interim_head_is_refused_at_its_first_digit() {
    let input = fixture("a-code-of-700-after-an-interim-head");
    assert_eq!(read(&input), Err(Problem::HeadUnreadable { at: 34 }));
    assert_eq!(read(&input[..35]), Err(Problem::HeadUnreadable { at: 34 }));
}

/// A head that ends past 8 KiB is refused, though its empty line is in the input.
#[test]
fn a_head_past_8_kib_is_refused() {
    let input = fixture("head-past-8-kib");
    assert!(input.len() > LONGEST);
    assert_eq!(read(&input), Err(Problem::HeadTooLarge));
}

/// Every file, as the fuzz target holds it: the oracle of the reader.
#[test]
fn every_regression_holds_the_properties_of_the_reader() {
    for (name, bytes) in inputs("proxy_head") {
        if let Err(broken) = oracle::holds(&bytes) {
            panic!("{name}: {broken}");
        }
    }
}

/// The replay of the regressions of `proxy_reply`, and the oracle of the SOCKS5 reader, which the
/// unit tests and the fuzz target hold too. A file of its own, for the oracle names its items
/// through `super` and the names here are the reader of HTTP.
#[path = "regressions/socks_reply.rs"]
mod socks_reply;
