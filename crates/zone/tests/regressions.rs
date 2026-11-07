//! Every input that ever failed the `zone_read`, the `zone_update`, the `replay_fold` or the
//! `zone_rewrite` fuzz target, replayed under `cargo test`.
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

/// The oracle of the escapes of a zone file, which the rules of a stub use. The fuzz targets use the
/// rest of it.
#[allow(dead_code)]
#[path = "support/escape_rules.rs"]
mod escape_rules;

/// The rule of a second mark, as the fuzz target `zone_read` holds it.
#[path = "support/mark_rules.rs"]
mod mark_rules;

/// The rules of the records of a transfer, as the fuzz target `zone_read` holds them.
#[path = "support/transfer_rules.rs"]
mod transfer_rules;

/// The rule that each frame carries the bound of the text, as the fuzz target `replay_fold` holds
/// it.
#[path = "support/replay_rules.rs"]
mod replay_rules;

/// The targets that have a replay below. A regression directory of another target would sit there
/// untested, so `every_regression_directory_is_replayed` fails on one.
const REPLAYED: &[&str] = &["zone_read", "zone_update", "replay_fold", "zone_rewrite"];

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

/// The zone the fuzz target reads from one input: the first byte chooses the apex, and whether the
/// zone has `record_expiry` where its quotient by 3 is odd. The rest is the text of up to four
/// files, split at the first three NUL bytes, as `files_of` of the target splits it.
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
    let files = files.with_record_expiry((choice / 3) % 2 == 1);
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
        noted: Vec::new(),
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

/// An update that adds `nas CNAME ns` to a zone where `ns CNAME nas`, so the zone after loops. Each
/// mode of the update compiled the zone after and named the loop by the first of its two names that
/// a walk of a map met, so strict mode and the mode of RFC 2136 named it apart in most runs. The
/// check walks the names in the order of their keys now, and both modes name `ns` on every run.
#[test]
fn a_loop_that_an_update_makes_is_named_the_same_in_both_modes() {
    let input = inputs("zone_update")
        .into_iter()
        .find(|(found, _)| found == "a-loop-named-by-either-name")
        .map(|(_, bytes)| bytes)
        .expect("the input");
    let (zone, message) = as_the_update_target_reads(&input).expect("an input with counts");
    let zone = zone.expect("the zone reads");
    let update = Update::parse(&message).expect("an update that reads");
    let ns = Name::from_text("ns.home.arpa").expect("a name this test writes");
    for _ in 0..16 {
        let rfc = zone.update(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH);
        let strict = zone.update_strict(&update, SerialScheme::Increment, SystemTime::UNIX_EPOCH);
        for (mode, refused) in [("RFC 2136", rfc), ("strict", strict)] {
            let Err(zone::UpdateError::Broken(ZoneError::ChainLoops { name, .. })) = &refused
            else {
                panic!("{mode}: {refused:?}");
            };
            assert_eq!(name, &ns, "{mode}");
        }
    }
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

/// Every input reads to a zone or a refusal without a panic, and a zone holds a SOA at its apex and
/// the rules of its transfer (`tests/support/transfer_rules.rs`). The text of `records.zone` read as
/// a static stub gives its servers or a refusal, as the target reads it.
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
            let order: Vec<&dns_proto::Record<'static>> = zone.transfer_order().collect();
            let holds: Vec<&dns_proto::Record<'static>> = zone.holds().collect();
            let broken = transfer_rules::broken(&order, &holds, &zone.transferable());
            assert_eq!(broken, None, "{name}: the transfer");
        }
    }
}

/// The zone and the transactions of one input of `replay_fold`, as the target reads them: the
/// text up to the first NUL byte, then frames of two octets of length and the fields of a
/// transaction, each sealed with the sequence one past the one before.
fn as_the_fold_reads(input: &[u8]) -> Option<(Zone, Vec<zone::journal::Transaction>)> {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    let (text, rest) = input.split_at(end);
    let id = ZoneId::new("fuzz").expect("an id this test writes");
    let apex = Name::from_text("home.arpa").expect("an apex this test writes");
    let zone = Zone::read(id, apex, core::str::from_utf8(text).ok()?).ok()?;
    let header = zone::journal::Header {
        zone: ZoneId::new("fuzz").expect("an id this test writes"),
        id: zone::journal::JournalId::new([1; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let mut rest = rest.get(1..).unwrap_or_default();
    let mut sequence = 0u64;
    while let [high, low, after @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(after.len());
        let (body, next) = after.split_at(length);
        rest = next;
        sequence += 1;
        let mut body = body.to_vec();
        if let Some(field) = body.get_mut(1..9) {
            field.copy_from_slice(&sequence.to_be_bytes());
        }
        let length = u32::try_from(body.len() + 32).expect("a frame of an input");
        let start = bytes.len();
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
        bytes.extend_from_slice(&body);
        let checksum = *blake3::hash(&bytes[start..]).as_bytes();
        bytes.extend_from_slice(&checksum);
    }
    let reading = zone::journal::read(&bytes).ok()?;
    let transactions = reading
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction);
    Some((zone, transactions.collect()))
}

/// The fold and the replay one by one of an input of `replay_fold`.
fn folded(
    input: &[u8],
) -> Option<(
    Result<Zone, zone::ReplayError>,
    Result<Zone, zone::ReplayError>,
)> {
    let (zone, transactions) = as_the_fold_reads(input)?;
    let each = transactions
        .iter()
        .try_fold(zone.clone(), |zone, transaction| zone.replay(transaction));
    Some((zone.replay_all(&transactions), each))
}

/// Every input of `replay_fold` folds to what the replay one by one gives, as the target holds it:
/// the same zone, the same error, or a zone where the replay one by one finds a zone that breaks a
/// rule. Then the break is not the last transaction, and the run up to it folds to the same
/// refusal. Where both give a zone, each frame carries the bound of the text
/// (`support/replay_rules.rs`), and each time of the zone is the time of a record that it serves.
#[test]
fn every_journal_folds_as_it_replays() {
    for (name, bytes) in inputs("replay_fold") {
        let Some((zone, transactions)) = as_the_fold_reads(&bytes) else {
            continue;
        };
        let Some((fold, each)) = folded(&bytes) else {
            continue;
        };
        match (&fold, &each) {
            (Ok(fold), Ok(each)) => {
                assert_eq!(fold, each, "{name}");
                replay_rules::bounds_carry(&zone, &transactions);
                assert!(fold.times_are_held(), "{name}");
            }
            (Err(fold), Err(each)) => assert_eq!(fold, each, "{name}"),
            (Ok(_), Err(zone::ReplayError::Broken { sequence, .. })) => {
                let at = transactions
                    .iter()
                    .position(|transaction| transaction.sequence == *sequence)
                    .unwrap_or_else(|| panic!("{name}: the broken transaction is in the run"));
                assert!(at + 1 < transactions.len(), "{name}: the break is the last");
                assert_eq!(zone.replay_all(&transactions[..=at]), each, "{name}");
            }
            _ => panic!("{name}: the fold gave {fold:?}, and the replay one by one {each:?}"),
        }
    }
}

/// A journal that breaks a rule and mends it folds to the mended zone, where the replay one by one
/// refuses its first transaction (`05-dynamic-updates.md`).
#[test]
fn a_mended_break_folds_to_its_head() {
    let bytes = inputs("replay_fold")
        .into_iter()
        .find(|(name, _)| name == "mended-break")
        .map(|(_, bytes)| bytes)
        .expect("the input mended-break");
    let (fold, each) = folded(&bytes).expect("an input that reads");
    assert!(
        matches!(each, Err(zone::ReplayError::Broken { sequence: 1, .. })),
        "{each:?}"
    );
    let head = fold.expect("the fold gives the zone at the head");
    assert_eq!(head.soa().serial, 3);
    // The alias, and no address: a fold that applied the serials alone serves the address.
    let www = Name::from_text("www.home.arpa").expect("a name");
    let Found::Alias(alias) = head.look_up(&www, RecordType::A) else {
        panic!("www is an alias at the head");
    };
    let mail = Name::from_text("mail.home.arpa").expect("a name");
    assert_eq!(alias.rdata, dns_proto::RData::Cname(mail));
    assert_eq!(alias.ttl.seconds(), 60);
    assert!(
        head.holds()
            .all(|record| record.name != www || record.record_type() == RecordType::CNAME),
        "www holds nothing but its alias"
    );
}

/// A run that ends at its break is refused by the fold as by the replay one by one: the mend of
/// the fold needs a transaction after the break.
#[test]
fn a_break_at_the_end_is_refused() {
    let bytes = inputs("replay_fold")
        .into_iter()
        .find(|(name, _)| name == "broken-last")
        .map(|(_, bytes)| bytes)
        .expect("the input broken-last");
    let (fold, each) = folded(&bytes).expect("an input that reads");
    assert!(
        matches!(each, Err(zone::ReplayError::Broken { sequence: 1, .. })),
        "{each:?}"
    );
    assert_eq!(fold, each);
}

/// A frame that deletes a line while off and adds its record again as new, with a time, replays to
/// the record served with that time, and the bound of the text counts its mark (ADR-156 point 2:
/// the adds come after the removals, and a new record takes its time). No `Change` writes the
/// frame: a change reads that line and that add as a turn on, which has no time. So its frame
/// refuses the time, and its bound lacks the mark. The target judged the bound of that change, and
/// failed on the 32 octets of the mark. `support/replay_rules.rs` now keeps that add out of the
/// change and counts its line and its mark by hand, and `every_journal_folds_as_it_replays` runs
/// it on this input. Breaks: a replay that keeps the record off, or drops its time, and a bound
/// that leaves the mark out.
#[test]
fn an_off_line_added_again_with_a_time_is_served_with_its_mark() {
    use zone::journal::{Addition, JournalError, Removal, Transaction};
    let bytes = inputs("replay_fold")
        .into_iter()
        .find(|(name, _)| name == "off-line-added-again-timed")
        .map(|(_, bytes)| bytes)
        .expect("the input off-line-added-again-timed");
    let (zone, transactions) = as_the_fold_reads(&bytes).expect("an input that reads");
    let [frame] = transactions.as_slice() else {
        panic!("one frame: {transactions:?}");
    };
    let line = zone
        .turned_off()
        .first()
        .expect("the zone holds a line off")
        .clone();
    let deleted = frame
        .removed
        .iter()
        .find(|removed| removed.record == line)
        .expect("the frame removes the line");
    assert_eq!(deleted.how, Removal::DeletedWhileOff);
    let again = frame
        .added
        .iter()
        .find(|added| added.record == line)
        .expect("the frame adds the record again");
    assert_eq!(again.how, Addition::New);
    let time = again
        .refreshed
        .and_then(|time| zone::Refreshed::new(time.get()))
        .expect("the add carries a time");

    let (fold, each) = folded(&bytes).expect("an input that reads");
    let after = each.expect("the frame replays");
    assert_eq!(fold.as_ref(), Ok(&after));
    assert!(after.turned_off().is_empty(), "the line leaves the list");
    assert!(
        after.holds().any(|record| *record == line),
        "the record is served"
    );
    assert_eq!(after.time_of(&line), Some(time));
    assert!(after.times_are_held());

    // The bound of the zone after: the SOA and the line go, the new SOA and the record with its
    // mark of 32 octets come.
    let soa = |zone: &Zone| {
        zone.holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .expect("a SOA")
            .clone()
    };
    let (soa_before, soa_after) = (soa(&zone), soa(&after));
    let bound = zone.text_bound()
        - Zone::record_text_bound(&soa_before, None)
        - Zone::record_text_bound(&line, None)
        + Zone::record_text_bound(&soa_after, None)
        + Zone::record_text_bound(&line, Some(time));
    assert_eq!(after.text_bound(), bound);
    assert_eq!(
        Zone::record_text_bound(&line, Some(time)) - Zone::record_text_bound(&line, None),
        32
    );

    // The change that names the same records is a turn on: its bound has no mark, and its frame
    // refuses the time, so no change writes this frame.
    let mut change = zone::Change::default();
    change.removed = vec![soa_before];
    change.added = vec![soa_after, line.clone()];
    change.off_removed = vec![line.clone()];
    let change = change
        .with_times(zone::Times::new(vec![(line.clone(), time)]).expect("one time"))
        .expect("a change takes a time on a record that it turns on");
    assert_eq!(
        change.text_bound_after(&zone, zone.text_bound()),
        Some(bound - 32)
    );
    assert!(matches!(
        Transaction::change(1, (1, 2), 0, [0; 16], &change),
        Err(JournalError::TimeUnwritten { .. })
    ));
}

/// The text and the document of one input of `zone_rewrite`, as the target reads them: the text up
/// to the first NUL byte, in the zone `home.arpa`. `None` where it does not read.
fn as_the_rewrite_reads(input: &[u8]) -> Option<(String, Zone, zone::Document)> {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    let text = core::str::from_utf8(input.get(..end)?).ok()?.to_owned();
    let id = ZoneId::new("fuzzed").expect("an id this test writes");
    let apex = Name::from_text("home.arpa").expect("an apex this test writes");
    let (zone, document) = Zone::read_document(id, apex, &Files::one(&text)).ok()?;
    Some((text, zone, document))
}

/// Mirrors the cheap check of `zone_rewrite` on the input `bytes`, named `name`: a change of nothing
/// gives the text back byte for byte, or `Canonical` for a text that ends in a backslash that
/// escapes nothing. A text with a backslash right before a CRLF line end comes back with each such
/// backslash written as `\013`: three bytes longer for each, the same records, and no such warning
/// (ADR-174). Gives the count of such lines, or `None` where the input reads as no zone.
fn gives_its_text_back(name: &str, bytes: &[u8]) -> Option<usize> {
    let (text, zone, document) = as_the_rewrite_reads(bytes)?;
    let escapes = text.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1;
    let crlf = zone.warnings().iter().find_map(|warning| match warning {
        zone::ZoneWarning::EscapedCrlf { lines, .. } => Some(*lines),
        _ => None,
    });
    let again = document.apply(&zone::Change::default());
    match (escapes, crlf) {
        (true, _) => assert_eq!(again, Err(zone::Rewrite::Canonical), "{name}"),
        (false, None) => assert_eq!(again.as_deref(), Ok(text.as_str()), "{name}"),
        (false, Some(lines)) => {
            let again = again.unwrap_or_else(|_| panic!("{name}: no text"));
            assert_eq!(again.len(), text.len() + 3 * lines, "{name}");
            let id = ZoneId::new("fuzzed").expect("an id this test writes");
            let apex = Name::from_text("home.arpa").expect("an apex this test writes");
            let read = Zone::read(id, apex, &again).expect("the text reads back");
            let warned = read
                .warnings()
                .iter()
                .any(|warning| matches!(warning, zone::ZoneWarning::EscapedCrlf { .. }));
            assert!(!warned, "{name}: {:?}", read.warnings());
            // The records as a set: a zone gives them in no fixed order.
            let held = |zone: &Zone| {
                let mut all: Vec<String> =
                    zone.holds().map(|record| format!("{record:?}")).collect();
                all.sort();
                all
            };
            assert_eq!(held(&read), held(&zone), "{name}");
        }
    }
    Some(crlf.unwrap_or(0))
}

#[test]
fn every_rewrite_input_gives_its_text_back() {
    for (name, bytes) in inputs("zone_rewrite") {
        gives_its_text_back(&name, &bytes);
    }
}

/// No regression input of `zone_rewrite` holds a backslash right before a CRLF line end, so the
/// arm of the replay for one runs here, on the seed `escaped-crlf` of the target, which holds two
/// (review RECA-008).
#[test]
fn a_rewrite_seed_with_a_backslash_before_a_crlf_line_end_gives_its_text_back() {
    let path = regressions_root()
        .parent()
        .expect("the directory of the fuzz targets")
        .join("seeds")
        .join("zone_rewrite")
        .join("escaped-crlf");
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    assert_eq!(gives_its_text_back("escaped-crlf", &bytes), Some(2));
}

/// The NS record at the apex has a comment with no mark whose later word starts `;refreshed=`. A
/// mark in front of it made that word a second mark, which the reader refused. A time on the NS
/// gives `Canonical` now. A time on `late`, whose line has a mark and no later word, changes that
/// mark, and the text reads back with the time.
#[test]
fn a_mark_never_goes_before_a_later_word_of_a_mark() {
    let bytes = inputs("zone_rewrite")
        .into_iter()
        .find(|(name, _)| name == "a-mark-before-a-later-word")
        .map(|(_, bytes)| bytes)
        .expect("the input a-mark-before-a-later-word");
    let (_, zone, document) = as_the_rewrite_reads(&bytes).expect("an input that reads");
    let time = zone::Refreshed::new(1_792_627_200).expect("a time");
    let timed = |owner: &str, rtype: RecordType| {
        let name = Name::from_text(owner).expect("a name");
        let record = zone
            .holds()
            .find(|record| record.name == name && record.record_type() == rtype)
            .expect("a record of the input")
            .clone();
        let mut change = zone::Change::default();
        change.added = vec![record.clone()];
        change
            .with_times(zone::Times::new(vec![(record, time)]).expect("one time"))
            .expect("a time of a record that the change adds")
    };
    assert_eq!(
        document.apply(&timed("home.arpa", RecordType::NS)),
        Err(zone::Rewrite::Canonical)
    );
    let text = document
        .apply(&timed("late.home.arpa", RecordType::A))
        .expect("the mark of late changes");
    assert!(
        text.contains("late IN A 192.0.2.30 ;refreshed=2026-10-22T00:00:00Z\n"),
        "{text}"
    );
    let apex = Name::from_text("home.arpa").expect("an apex");
    let again = Zone::read(ZoneId::new("fuzzed").expect("an id"), apex, &text)
        .unwrap_or_else(|refused| panic!("the text is refused: {refused}"));
    let late = Name::from_text("late.home.arpa").expect("a name");
    let record = again
        .holds()
        .find(|record| record.name == late)
        .expect("late");
    assert_eq!(again.time_of(record), Some(time));
}

/// A comment with a mark and then a later word that holds `;refreshed=` twice, as a URL can,
/// reads with its mark. ADR-156 counts a second mark only inside the word of the time or at the
/// start of a later word. The oracle of the target applied the rule at every `;refreshed=`, so it
/// took the text inside the word for a second mark and failed on a correct read. The zone reads,
/// and `nas` and `www` hold their time, and `ns` holds none.
#[test]
fn a_mark_inside_a_later_word_is_comment() {
    let bytes = fixture("a-mark-before-a-url-with-a-mark");
    let (apex, read) = as_the_target_reads(&bytes);
    let zone = read.unwrap_or_else(|refused| panic!("the input is refused: {refused}"));
    assert_eq!(apex.to_string(), "home.arpa.");
    assert_eq!(zone.apex(), &apex);
    let time = zone::Refreshed::new(1_792_584_000).expect("a time");
    let time_at = |owner: &str| {
        let name = Name::from_text(&format!("{owner}.home.arpa")).expect("a name");
        let record = zone
            .holds()
            .find(|record| record.name == name && record.record_type() == RecordType::A)
            .unwrap_or_else(|| panic!("no A record at {owner}"));
        zone.time_of(record)
    };
    assert_eq!(time_at("nas"), Some(time), "nas");
    assert_eq!(time_at("www"), Some(time), "www");
    assert_eq!(time_at("ns"), None, "ns");
}

/// The rule of a second mark that the target holds: a mark inside a later word is comment, and a
/// refusal is right only where the comment of the line holds a second mark. The sixth line of the
/// regression input is the first case.
#[test]
fn the_oracle_of_a_second_mark_follows_the_reader() {
    let bytes = fixture("a-mark-before-a-url-with-a-mark");
    let text = String::from_utf8_lossy(&bytes[1..]).into_owned();
    let line = text.split('\n').nth(5).expect("a sixth line");
    assert!(line.starts_with("www IN A"), "{line}");
    let comment = &line[line.find(';').expect("a comment")..];
    assert!(!mark_rules::second_mark(comment));
    assert!(!mark_rules::twice_holds(line));
    let later = ";refreshed=T see a;refreshed=b;refreshed=c";
    assert!(!mark_rules::second_mark(later));
    assert!(!mark_rules::twice_holds(&format!(
        "a IN A 192.0.2.1 {later}"
    )));
    for twice in [
        ";refreshed=T;refreshed=x",
        ";refreshed=T ;refreshed=x",
        ";refreshed=T see a ;refreshed=b",
    ] {
        assert!(mark_rules::second_mark(twice), "{twice}");
        assert!(mark_rules::twice_holds(&format!(
            "a IN A 192.0.2.1 {twice}"
        )));
    }
    // A line that hides its first `;` in a quote or after a backslash falls back to any mark.
    assert!(mark_rules::twice_holds(
        "a TXT \"x;y\" ;refreshed=T ;refreshed=x"
    ));
}
