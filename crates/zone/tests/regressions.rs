//! Every input that ever failed the `zone_read` or the `zone_update` fuzz target, replayed under
//! `cargo test`.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dns_proto::{Name, ProtoError, Rcode, RecordType, Update};
use zone::{Files, Found, MAX_TEXT_BYTES, SerialScheme, Served, Zone, ZoneError, ZoneId, Zones};

/// The rules of a static stub, as the fuzz target `zone_read` holds them.
#[path = "support/stub_rules.rs"]
mod stub_rules;

/// The targets that have a replay below. A regression directory of another target would sit there
/// untested, so `every_regression_directory_is_replayed` fails on one.
const REPLAYED: &[&str] = &["zone_read", "zone_update"];

fn regressions_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
}

/// Every input file, in a stable order, with every failure loud. The README is not an input.
fn inputs(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = regressions_root().join(target);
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
    inputs("zone_read")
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

/// The zone and the message that the `zone_update` target reads from one of its inputs: the text
/// before the first NUL is the zone `home.arpa`, the two bytes after it are the counts of the two
/// sections, and the records follow, behind a header and a zone section that the target writes.
/// `None` where the target returns before it reads the message.
fn as_the_update_target_reads(input: &[u8]) -> Option<(Result<Zone, ZoneError>, Vec<u8>)> {
    let split = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    let (text, rest) = input.split_at(split);
    let [prerequisites, updates, records @ ..] = rest.get(1..).unwrap_or_default() else {
        return None;
    };
    let apex = Name::from_text("home.arpa").expect("an apex this test writes");
    let id = ZoneId::new("fuzzed").expect("an id this test writes");
    let zone = Zone::read(id, apex.clone(), &String::from_utf8_lossy(text));
    let mut message = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, *prerequisites];
    message.extend_from_slice(&[0x00, *updates, 0x00, 0x00]);
    apex.write(&mut message);
    message.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    message.extend_from_slice(records);
    Some((zone, message))
}

/// The records of a zone as text that keeps the case of every name and the bytes of the data,
/// sorted.
fn records_of(zone: &Zone) -> Vec<String> {
    let mut records: Vec<String> = zone
        .holds()
        .map(|record| {
            let mut wire = Vec::new();
            record.rdata.write(&mut wire);
            let (name, ttl) = (&record.name, record.ttl.seconds());
            format!("{name} {ttl} {} {wire:02X?}", record.record_type())
        })
        .collect();
    records.sort();
    records
}

/// An update that adds a CAA with a reserved flag. `Update::parse` took it, the zone held it, and
/// the export of the zone did not read back. The parse refuses it now, as a zone file refuses it.
#[test]
fn a_caa_with_a_reserved_flag_is_no_update() {
    let input = inputs("zone_update")
        .into_iter()
        .find(|(found, _)| found == "caa-with-a-reserved-flag")
        .map(|(_, bytes)| bytes)
        .expect("the input");
    let (zone, message) = as_the_update_target_reads(&input).expect("an input with counts");
    zone.expect("the zone reads");
    let refused = Update::parse(&message).expect_err("a CAA with a reserved flag");
    assert!(
        matches!(
            refused,
            ProtoError::UpdateBreaksRule {
                rtype: RecordType::CAA,
                rule: "the flags set no bit but 128, the critical flag",
                ..
            }
        ),
        "{refused}"
    );
}

/// An update whose changes leave a zone that breaks a rule, after a change that RFC 2136 ignores:
/// a CNAME at `nas`, which holds other data. The mode of the RFC applies every change and refuses
/// the zone after. Strict mode stops at the CNAME and names it. The target first required the two
/// refusals to be the same, which this input proved wrong.
#[test]
fn strict_mode_stops_at_an_ignored_change_before_a_broken_zone() {
    let input = inputs("zone_update")
        .into_iter()
        .find(|(found, _)| found == "strict-stops-before-a-broken-zone")
        .map(|(_, bytes)| bytes)
        .expect("the input");
    let (zone, message) = as_the_update_target_reads(&input).expect("an input with counts");
    let zone = zone.expect("the zone reads");
    let update = Update::parse(&message).expect("an update that reads");
    let rfc = zone.update(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH);
    assert!(matches!(rfc, Err(zone::UpdateError::Broken(_))), "{rfc:?}");
    let strict = zone.update_strict(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH);
    assert!(
        matches!(
            strict,
            Err(zone::UpdateError::Ignored {
                rtype: RecordType::CNAME,
                rule: zone::Ignored::CnameBesideData,
                ..
            })
        ),
        "{strict:?}"
    );
}

/// An update that adds `nas A 192.0.2.11`, deletes `nas A 192.0.2.10` and adds it back unchanged.
/// The change of the update, replayed onto the zone before, gives the zone after it, set by set in
/// order, and the record keeps its place before the new one.
#[test]
fn a_record_deleted_and_added_back_keeps_its_place() {
    use zone::journal::{Added, Addition, Kind, Removal, Removed, Transaction};
    let input = inputs("zone_update")
        .into_iter()
        .find(|(found, _)| found == "a-record-deleted-and-added-back")
        .map(|(_, bytes)| bytes)
        .expect("the input");
    let (zone, message) = as_the_update_target_reads(&input).expect("an input with counts");
    let zone = zone.expect("the zone reads");
    let update = Update::parse(&message).expect("an update that reads");
    let applied = zone
        .update(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH)
        .expect("the update applies");
    let transaction = Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: zone.soa().serial,
        serial_after: applied.zone.soa().serial,
        time: 0,
        command: [0; 16],
        removed: applied
            .change
            .removed
            .iter()
            .map(|record| Removed {
                record: record.clone(),
                how: Removal::Deleted,
            })
            .collect(),
        added: applied
            .change
            .added
            .iter()
            .map(|record| Added {
                record: record.clone(),
                refreshed: None,
                how: Addition::New,
            })
            .collect(),
    };
    let replayed = zone.replay(&transaction).expect("the change replays");
    let in_order = |zone: &Zone| {
        let mut sets: std::collections::BTreeMap<(String, u16), Vec<String>> =
            std::collections::BTreeMap::new();
        for record in zone.holds() {
            let mut wire = Vec::new();
            record.rdata.write(&mut wire);
            let key = (
                record.name.to_string().to_ascii_lowercase(),
                record.record_type().value(),
            );
            sets.entry(key).or_default().push(format!(
                "{} {} {wire:02X?}",
                record.name,
                record.ttl.seconds()
            ));
        }
        sets
    };
    assert_eq!(in_order(&replayed), in_order(&applied.zone));
    let nas = Name::from_text("nas.home.arpa").expect("a name this test writes");
    let Found::Data(records) = applied.zone.look_up(&nas, RecordType::A) else {
        panic!("nas holds its A set");
    };
    let addresses: Vec<String> = records
        .iter()
        .map(|record| record.rdata.to_string())
        .collect();
    assert_eq!(addresses, ["192.0.2.10", "192.0.2.11"]);
}

/// Mirrors the cheap checks of `zone_update`: every input reads, parses and updates without a panic,
/// a refusal carries a code of RFC 2136, and the export of the zone after an update reads back to the
/// same records.
#[test]
fn every_update_input_runs_without_a_panic() {
    for (name, bytes) in inputs("zone_update") {
        let Some((Ok(zone), message)) = as_the_update_target_reads(&bytes) else {
            continue;
        };
        let Ok(update) = Update::parse(&message) else {
            continue;
        };
        let applied = match zone.update(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH) {
            Ok(applied) => applied,
            Err(error) => {
                let codes = [
                    Rcode::NOTZONE,
                    Rcode::NXDOMAIN,
                    Rcode::YXDOMAIN,
                    Rcode::NXRRSET,
                    Rcode::YXRRSET,
                    Rcode::REFUSED,
                ];
                assert!(codes.contains(&error.rcode()), "{name}: {error}");
                continue;
            }
        };
        // An export past the text that one zone reads is refused by the reader, and the target passes
        // over it the same way. Review found the replay reading it.
        let exported = applied.zone.export();
        if exported.len() > MAX_TEXT_BYTES {
            continue;
        }
        let again = Zone::read(
            ZoneId::new("fuzzed").expect("an id this test writes"),
            applied.zone.apex().clone(),
            &exported,
        )
        .unwrap_or_else(|error| panic!("{name}: the export does not read back: {error}"));
        assert_eq!(records_of(&again), records_of(&applied.zone), "{name}");
    }
}

/// Every directory of regression inputs has a replay in this file.
#[test]
fn every_regression_directory_is_replayed() {
    let root = regressions_root();
    let entries = std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("reading {}: {error}", root.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", root.display()))
            .path();
        if !path.is_dir() {
            continue;
        }
        let target = file_name(&path);
        assert!(
            REPLAYED.contains(&target.as_str()),
            "{target} has regression inputs and no replay in this file"
        );
    }
}

/// A static stub that gives an address to a name outside its zone. The master reader leaves the
/// owner to the compile of a zone, which a stub never runs, so the stub held the address, and the
/// rules of `zone_read` failed on it. The stub refuses the record at its line now.
#[test]
fn an_address_outside_the_stub_is_refused() {
    let bytes = fixture("stub-address-outside");
    let text = String::from_utf8_lossy(bytes.get(1..).unwrap_or_default()).into_owned();
    let (apex, _) = as_the_target_reads(&bytes);
    let refused = zone::StubServers::read(&apex, &text).expect_err("an address outside");
    assert!(
        matches!(refused, zone::StubError::Outside { .. }),
        "{refused}"
    );
    assert_eq!(refused.line(), Some(3), "{refused}");
}

/// The text of a `stub.zone` after the apex byte, read as the target reads it.
fn learned(name: &str) -> Result<zone::LearnedStub, zone::LearnedStubError> {
    let bytes = fixture(name);
    let (apex, _) = as_the_target_reads(&bytes);
    zone::LearnedStub::read(
        &apex,
        &String::from_utf8_lossy(bytes.get(1..).unwrap_or_default()),
    )
}

/// A `stub.zone` that the server writes reads, with its timers and its servers: two inside the
/// zone and outside, one with an A and an AAAA record.
#[test]
fn a_learned_stub_reads_with_its_timers() {
    let stub = learned("learned-stub").expect("a learned stub");
    let timers = stub.timers();
    assert_eq!(
        (
            timers.refresh().as_secs(),
            timers.retry().as_secs(),
            timers.expire().as_secs()
        ),
        (3_600, 600, 604_800)
    );
    let servers = stub.servers().servers();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].addresses().len(), 2);
}

/// A `stub.zone` of 1970 with the shortest timers reads, and is expired at any later time.
#[test]
fn a_learned_stub_of_1970_is_expired() {
    let stub = learned("learned-stub-expired").expect("a learned stub");
    assert_eq!(stub.state(SystemTime::now()), zone::StubState::Expired);
}

/// A `stub.zone` without its first line is not loaded.
#[test]
fn a_learned_stub_without_its_line_is_not_loaded() {
    assert_eq!(
        learned("learned-stub-no-line"),
        Err(zone::LearnedStubError::NoRefreshLine)
    );
}

/// A `stub.zone` with a refresh of 60 seconds is not loaded, because no refresh writes one.
#[test]
fn a_learned_stub_outside_its_bounds_is_not_loaded() {
    assert_eq!(
        learned("learned-stub-bounds"),
        Err(zone::LearnedStubError::Bounds {
            field: zone::RefreshField::Refresh
        })
    );
}

/// Every input reads to a zone or a refusal without a panic, and a zone holds a SOA at its apex. The
/// text of `records.zone` read as a static stub gives its servers or a refusal, as the target reads
/// it.
#[test]
fn every_input_reads_without_a_panic() {
    for (name, bytes) in inputs("zone_read") {
        let text = String::from_utf8_lossy(bytes.get(1..).unwrap_or_default()).into_owned();
        let start = text.split('\0').next().unwrap_or_default();
        let (apex, read) = as_the_target_reads(&bytes);
        stub_rules::stub_holds(&apex, start, &name);
        stub_rules::learned_holds(&apex, start, &name);
        if let Ok(zone) = read {
            assert!(
                matches!(zone.look_up(&apex, RecordType::SOA), Found::Data(_)),
                "{name}: no SOA at the apex"
            );
        }
    }
}
