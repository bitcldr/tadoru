//! Every hostile input of the `proxy_header` fuzz target, replayed under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! fixture stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use server::proxy::{Carrier, Header, LONGEST, Read, Refusal, read};

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("proxy_header")
}

/// Every file but the README, in a stable order, with every failure loud. A directory that quietly
/// reads nothing tests nothing.
fn inputs() -> Vec<(String, Vec<u8>)> {
    let dir = regressions_dir();
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", dir.display()))
            .path();
        if !path.is_file() || path.extension().is_some_and(|extension| extension == "md") {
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

/// The carrier and the octets of one input, as the target reads them: bit 0 of the first octet
/// set is a datagram.
fn as_the_target_reads(input: &[u8]) -> (Carrier, &[u8]) {
    let (control, rest) = input.split_first().unwrap_or((&0, &[]));
    let carrier = if control & 1 == 0 {
        Carrier::Stream
    } else {
        Carrier::Datagram
    };
    (carrier, rest)
}

/// What the reader gives when it is fed as a transport feeds it, or `None` where it asks for
/// octets that the input does not hold. The bounds of the target hold on the way.
fn fed(input: &[u8], carrier: Carrier) -> Option<Result<(Header, usize), Refusal>> {
    let mut taken = 0;
    loop {
        match read(&input[..taken], carrier) {
            Ok(Read::Incomplete { more }) => {
                assert!(more > 0, "asked for no octets after {taken}");
                assert!(taken + more <= LONGEST, "asked past {LONGEST} octets");
                if taken + more > input.len() {
                    let whole = read(input, carrier);
                    assert!(
                        !matches!(whole, Ok(Read::Complete { .. })),
                        "the feed waits and the whole input gave {whole:?}"
                    );
                    return None;
                }
                taken += more;
            }
            Ok(Read::Complete { header, length }) => {
                assert_eq!(length, taken, "a header that names octets it was not given");
                return Some(Ok((header, length)));
            }
            Err(refusal) => return Some(Err(refusal)),
        }
    }
}

fn fixture(name: &str) -> Vec<u8> {
    inputs()
        .into_iter()
        .find(|(found, _)| found == name)
        .unwrap_or_else(|| panic!("no fixture named {name}"))
        .1
}

/// A datagram that breaks the prefix after its `P` is missing a header, fed or read whole.
#[test]
fn a_datagram_that_breaks_the_prefix_late_is_missing_a_header() {
    let input = fixture("datagram-prefix-broken-late");
    let (carrier, octets) = as_the_target_reads(&input);
    assert_eq!(carrier, Carrier::Datagram);
    let refusal = fed(octets, carrier)
        .expect("the reader refuses before the input ends")
        .expect_err("not a header");
    assert_eq!(refusal.label(), "missing");
    assert_eq!(
        read(octets, carrier).expect_err("not a header").label(),
        "missing"
    );
}

/// Every file, as the target holds it: the bounds of the feed, and the same answer read whole
/// where the feed ends.
#[test]
fn every_regression_reads_the_same_fed_or_whole() {
    for (name, input) in inputs() {
        let (carrier, octets) = as_the_target_reads(&input);
        let Some(fed) = fed(octets, carrier) else {
            continue;
        };
        match (fed, read(octets, carrier)) {
            (Ok(header), Ok(Read::Complete { header: h, length })) => {
                assert_eq!(header, (h, length), "{name}");
            }
            (Err(refusal), Err(other)) => assert_eq!(refusal, other, "{name}"),
            (fed, whole) => panic!("{name}: fed {fed:?}, whole {whole:?}"),
        }
    }
}
