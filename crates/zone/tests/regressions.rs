//! Every input that ever failed the `zone_read` fuzz target, replayed under `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use dns_proto::{Name, RecordType};
use zone::{Files, Found, Served, Zone, ZoneError, ZoneId, Zones};

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
        .join("zone_read")
}

/// Every input file, in a stable order, with every failure loud. The README is not an input.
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

/// The names of the files after the first, as the fuzz target names them.
const INCLUDED: [&str; 3] = ["a.zone", "b.zone", "c.zone"];

/// The zone the fuzz target reads from one input: the first byte chooses the apex, and the rest
/// is the text of up to four files, split at the first three NUL bytes, as `files_of` of the target
/// splits it.
fn as_the_target_reads(input: &[u8]) -> (Name<'static>, Result<Zone, ZoneError>) {
    let (choice, text) = input.split_first().unwrap_or((&0, &[]));
    let apex = match choice % 3 {
        0 => Name::from_text("home.arpa"),
        1 => Name::from_text("iot.home.arpa"),
        _ => Name::from_text("."),
    }
    .expect("an apex this test writes");
    let text = String::from_utf8_lossy(text);
    let id = ZoneId::new("fuzzed").expect("an id this test writes");
    let mut parts = text.splitn(1 + INCLUDED.len(), '\0');
    let mut files = Files::one(parts.next().unwrap_or_default());
    for (name, part) in INCLUDED.iter().zip(parts) {
        files.insert(name, part);
    }
    let read = Zone::read_files(id, apex.clone(), &files);
    (apex, read)
}

fn fixture(name: &str) -> Vec<u8> {
    inputs()
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, bytes)| bytes)
        .unwrap_or_else(|| panic!("no input named {name}"))
}

/// An owner with `*` in the middle, `a.b.*.iot.home.arpa.`, makes `*.iot.home.arpa.` an empty
/// non-terminal. RFC 4592 section 4.9 makes that a wildcard with no data of its own, so a name no
/// line wrote answers NODATA rather than NXDOMAIN. The zone did this right, and the fuzz target
/// counted a wildcard only in the first label of an owner.
#[test]
fn a_wildcard_in_the_middle_of_an_owner_answers_nodata() {
    let (apex, read) = as_the_target_reads(&fixture("wildcard-in-the-middle"));
    let zone = read.expect("the file reads");
    assert_eq!(apex.to_string(), "iot.home.arpa.");
    let absent = Name::from_text("no-line-wrote-this.iot.home.arpa").expect("a name");
    assert_eq!(zone.look_up(&absent, RecordType::A), Found::NoData);
}

/// An NS target below a DNAME at the apex. `Zone::read` does not check targets, so the zone reads.
/// A set of one checks them, and refuses the target as `Zone::check_targets` does (RFC 6672 section
/// 5.1). The fuzz target took the refusal of the set for a crash.
#[test]
fn a_target_below_a_dname_reads_alone_and_is_refused_in_a_set() {
    let (apex, read) = as_the_target_reads(&fixture("ns-below-a-dname-at-the-apex"));
    let zone = read.expect("the file reads");
    assert_eq!(apex.to_string(), "iot.home.arpa.");
    let alone = zone.check_targets().expect_err("a target below a DNAME");
    assert!(
        matches!(alone, ZoneError::TargetBelowDname { .. }),
        "{alone}"
    );
    let set = Zones::new(vec![zone], Served::Upstream).expect_err("a target below a DNAME");
    assert_eq!(alone, set);
}

/// A wildcard name that holds an ANAME alone, with a cut below it. The owner and the name between it
/// and the cut exist, so each answers NODATA. The zone left an owner of an ANAME alone out of its
/// names, and the fuzz target found the owner answering NXDOMAIN.
#[test]
fn an_owner_of_an_aname_alone_is_a_name() {
    let (apex, read) = as_the_target_reads(&fixture("aname-owner-above-a-cut"));
    let zone = read.expect("the file reads");
    assert_eq!(apex.to_string(), "iot.home.arpa.");
    for owner in ["*.iot.home.arpa", "b.*.iot.home.arpa"] {
        let owner = Name::from_text(owner).expect("a name");
        assert_eq!(
            zone.look_up(&owner, RecordType::MX),
            Found::NoData,
            "{owner}"
        );
    }
}

/// Every input reads to a zone or a refusal without a panic, and a zone holds a SOA at its apex.
#[test]
fn every_input_reads_without_a_panic() {
    for (name, bytes) in inputs() {
        let (apex, read) = as_the_target_reads(&bytes);
        if let Ok(zone) = read {
            assert!(
                matches!(zone.look_up(&apex, RecordType::SOA), Found::Data(_)),
                "{name}: no SOA at the apex"
            );
        }
    }
}
