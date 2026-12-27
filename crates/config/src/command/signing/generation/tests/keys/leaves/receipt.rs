//! The receipt of an override that ended the signing of a held name with no change of the zone: what a
//! start, a later pass and the clean-up of the old files make of it.

use state::{
    AuditState, NewDecision, NewOverride, OverrideWay, SigningBasis, SigningTarget, TargetRow,
};
use tadoru_core::Acting;

use super::*;
use crate::command::witness::tests::started_with;

/// The last words of the audit row of the override `command` that ended the signing of `example.test`.
pub(super) fn applied() -> Option<(AuditState, Option<String>)> {
    Some((AuditState::Applied, Some(sentence())))
}

impl Server {
    pub(super) fn ended_as(&self, command: &str) -> Option<(AuditState, Option<String>)> {
        let command = CommandId::new(command).unwrap();
        let row = self.manager.control.signing_override(&command).unwrap();
        row.map(|row| (row.state, row.result))
    }
}

impl Zoned {
    /// A disk on which `example.test` left the signed state by `payload`, and then a hold with the word
    /// `word`, the signed version and the key file of before came back, as a restore brings them.
    pub(super) fn held_after(payload: Payload, after: After, word: &str) -> Self {
        let zoned = Self::new();
        let key = zoned.keys.octets(CURRENT).unwrap();
        let version = std::fs::read(zoned.disk.path(Which::Committed)).unwrap();
        {
            let server = zoned.start();
            let _permitted = Permitted::new();
            server.save("change", payload).unwrap();
            if after == After::Other {
                server.manager.witness().run_serial_moves(at(30));
            }
        }
        zoned.keys.take(RETIRED).unwrap();
        zoned.keys.put(CURRENT, key);
        zoned.puts_a_version(&version);
        hold(&zoned.disk.dir, APEX);
        zoned
            .disk
            .outside(&format!("UPDATE signing_holds SET word = '{word}'"));
        zoned
    }

    /// The same for a zone that stays with no table.
    pub(super) fn held_plain() -> Self {
        Self::held_after(replace(META, PLAIN), After::Zone, "none")
    }

    pub(super) fn puts_a_version(&self, octets: &[u8]) {
        let path = self.disk.path(Which::Committed);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, octets).unwrap();
    }

    /// The signing of the name ended with each of its files, and the clients have what stands there.
    pub(super) fn ended(&self, server: &Server, after: After, case: &str) {
        let facts = facts(&self.disk);
        assert!(
            facts.holds.is_empty() && facts.served_signed.is_empty(),
            "{case}"
        );
        assert!(facts.targets.is_empty(), "{case}: {:?}", facts.targets);
        assert!(!self.disk.is_open(), "{case}");
        assert!(held(server).is_empty(), "{case}");
        assert_eq!(self.disk.files(), (false, false), "{case}");
        assert_eq!(self.keys.names(), [RETIRED], "{case}");
        assert_eq!(self.keys.identity(RETIRED), Some(self.from), "{case}");
        assert_eq!(server.ended_as("leave"), applied(), "{case}");
        serves(server, after, case);
    }
}

pub(super) fn serves(server: &Server, after: After, case: &str) {
    let served = plain_serial(server);
    match after {
        After::Zone | After::Other => assert!(served.is_ok(), "{case}: {served:?}"),
        After::NoRecords => assert!(served.is_err(), "{case}: {served:?}"),
        After::Nothing => assert_eq!(served, Err(String::from("nothing")), "{case}"),
    }
}

/// The version of the zone `example-test` that a server signed at another name.
pub(super) fn version_of_another_name() -> Vec<u8> {
    let zoned = Zoned::held_plain();
    let of_other = octets_of(&new_file("renamed.test", 1));
    zoned.keys.put(CURRENT, of_other);
    std::fs::remove_file(zoned.disk.path(Which::Committed)).unwrap();
    let server = zoned.start();
    server.save("renamed", renamed_and_signed()).unwrap();
    std::fs::read(zoned.disk.path(Which::Committed)).unwrap()
}

/// The zone `example-test` with the name `renamed.test` and a policy.
pub(super) fn renamed_and_signed() -> Payload {
    Payload::Batch(vec![
        replace(META, &signed_for(14).replace(APEX, "renamed.test")),
        replace(RECORDS, &records_at("renamed.test", 9, 9)),
    ])
}

impl Zoned {
    /// What the store and the ledger have of an override that ended the hold right before a cut.
    fn leaves_a_receipt(&self) {
        let command = CommandId::new("leave").unwrap();
        let (audit, apex) = ([5; 16], wire(APEX));
        let root = state_root(&self.disk.dir);
        let row = NewOverride {
            audit,
            command: &command,
            apex: &apex,
            asked: OverrideWay::Leave,
            actor: "a-1",
            by: &Acting::session("a-1", "ann", "s-1", None),
            shown: "held",
            said: "leave it",
        };
        let ledger = state::ControlStore::open(&root).unwrap();
        ledger.record_override(&row, at(40)).unwrap();
        ledger.close().unwrap();
        let base = self.disk.row(APEX);
        let target = SigningTarget {
            apex,
            zone_id: Some(id().as_str().to_owned()),
            base: Some(state::BaseRow {
                serial: base.serial,
                digest: base.digest,
                digest_version: base.digest_version,
            }),
            row: TargetRow::Stays,
            fact: state::SignedFact::End,
            ends_hold: Some(None),
            source: None,
            key_before: Some(*self.from.octets()),
            key_after: None,
            frames: None,
            end: None,
            permission: Some(Permission::asked(audit)),
            retired_name: Some(String::from(RETIRED)),
            key_note: None,
            rollover: None,
        };
        let new = NewDecision {
            command,
            kind: state::DecisionKind::Leave,
            targets: vec![target],
        };
        let store = state::testing::witness(&root).unwrap();
        store
            .decide(&new, &SigningBasis::default(), at(41))
            .unwrap();
    }
}

/// A cut right after the write that ended the hold. The start serves the zone, the old version and the key
/// file go, the audit row is applied and says where the key file is, and the receipt goes. No other writer
/// waits, and a second start changes nothing. The row waits for the publication.
/// Breaks: the row has its end before the clients have the zone. The record is one of an unknown kind, which bars each writer. The old files stay for the next
/// start.
#[test]
fn a_start_ends_a_signing_by_its_receipt() {
    let zoned = Zoned::held_plain();
    zoned.leaves_a_receipt();
    let keys = zoned.keys.clone();
    let with =
        |manager| crate::command::with_key_files(manager, move || Ok(Box::new(keys.clone())));
    let command = CommandId::new("leave").unwrap();
    let (server, ..) = started_with(&zoned.disk.dir, NOW + 60, with, |manager| {
        let row = manager.control.signing_override(&command).unwrap().unwrap();
        assert_eq!(row.state, AuditState::Received, "before the publication");
    });
    drop(server);
    for start in ["first", "second"] {
        let server = zoned.start();
        zoned.ended(&server, After::Zone, start);
        server.update(start, 7).unwrap();
    }
}

/// The ledger does not read one of its rows at each start. A start that cannot prove the receipt of an end
/// of signing ends before it touches a file, though no word of the ledger names that receipt. Once the
/// proof works, the row of that end is applied also while the old files wait.
/// Breaks: only a row of the ledger, or an ended record, names a receipt to prove. The same for the end of
/// the rows.
#[test]
fn a_receipt_is_proven_with_no_word_of_the_ledger() {
    let zoned = Zoned::held_plain();
    zoned.leaves_a_receipt();
    // An apex that is no name.
    zoned.disk.outside(
        "INSERT INTO signing_overrides (audit, command, apex, asked, actor, shown, said, state,
             received_at)
         VALUES (randomblob(16), 'unread', x'0441', 'serve', 'a-1', '', '', 'received', 1)",
    );
    stop_proofs(&zoned.disk, None);
    {
        let manager = ConfigManager::open(&roots_of(&zoned.disk.dir)).unwrap();
        let keys = zoned.keys.clone();
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(keys.clone())));
        let _witness = manager.witness().open_witness(at(42)).unwrap();
        let error = manager.recover(at(42)).unwrap_err().to_string();
        assert!(error.contains("start the server again"), "{error}");
        assert!(error.contains(APEX), "{error}");
    }
    assert_eq!(zoned.disk.files(), (true, false));
    assert_eq!(zoned.keys.names(), [CURRENT]);

    let_proofs(&zoned.disk);
    zoned.keys.fail("retire", STEP, usize::MAX);
    let server = zoned.start();
    serves(&server, After::Zone, "proven");
    let (state, says) = server.ended_as("leave").unwrap();
    assert_eq!(state, AuditState::Applied);
    assert!(says.unwrap().ends_with("Its key file is not retired yet"));
    assert!(zoned.disk.is_open());
}

/// The key file does not get its name over two starts. The zone serves, no writer waits, and the audit row
/// is applied and says that the file is still there. Once the rename works, a pass gives the row its last
/// words, and the receipt goes.
/// Breaks: the audit row waits for the clean-up. The receipt goes with the first words. The row keeps its
/// first words.
#[test]
fn an_audit_row_does_not_wait_for_the_old_files() {
    let zoned = Zoned::held_plain();
    zoned.leaves_a_receipt();
    zoned.keys.fail("retire", STEP, usize::MAX);
    let mut server = zoned.start();
    for start in ["first", "second"] {
        serves(&server, After::Zone, start);
        let (state, says) = server.ended_as("leave").unwrap();
        assert_eq!(state, AuditState::Applied, "{start}");
        let says = says.unwrap();
        assert!(says.ends_with("Its key file is not retired yet"), "{says}");
        assert!(zoned.disk.is_open(), "{start}");
        assert_eq!(zoned.keys.loaded(), [CURRENT], "{start}");
        server.update(start, 7).unwrap();
        if start == "first" {
            drop(server);
            server = zoned.start();
        }
    }
    zoned.keys.heal();
    server.manager.settle_signing(at(95));
    zoned.ended(&server, After::Zone, "after the rename");
}

/// The key file keeps its place, because another file has its new name. The signing ended, and the record
/// stays. So no table signs with that key again, in the same process and after a start. A new key of this server takes its place, and then the record goes.
/// Break: the end of the audit row lets each receipt go.
#[test]
fn a_key_file_that_stays_does_not_sign_again() {
    let zoned = Zoned::held_plain();
    zoned.leaves_a_receipt();
    zoned
        .keys
        .fail("retire", KeyFileFault::NameTaken, usize::MAX);
    let mut server = zoned.start();
    zoned.keys.heal();
    server.says_the_record_is_gone();
    for start in ["same", "first", "second"] {
        serves(&server, After::Zone, start);
        let (state, says) = server.ended_as("leave").unwrap();
        assert_eq!(state, AuditState::Applied, "{start}");
        assert!(says.unwrap().contains("Its key file stays at"), "{start}");
        assert!(zoned.disk.is_open(), "{start}");
        let refused = server.save(&format!("table-{start}"), replace(META, &signed_for(14)));
        let says = refused.unwrap_err().to_string();
        assert!(
            says.contains("is the one of a signing that ended"),
            "{says}"
        );
        drop(server);
        server = zoned.start();
    }
    let makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    let asked = ("k", Some(zoned.from));
    let table = replace(META, &signed_for(14));
    let saved = server.save_keys_as_asked("fresh", table, asked, &mut { makes });
    saved.unwrap();
    server.manager.settle_signing(at(95));
    assert!(!zoned.disk.is_open(), "the new key is in place");
}

/// A signed version stands at the place of a zone whose signing ended, and each header is read before the
/// delete. A version of another name stays, and so does one of a later form, whose name this build cannot
/// read. Neither keeps the clean-up open. A damaged one can serve nobody, so it goes. A read that failed
/// is tried again, and until then the version and the key file stay.
/// Breaks: the versions go by the id of the zone alone. A version that stays keeps the record open. A
/// damaged one stays. A read that failed counts as no file.
#[test]
fn a_signed_version_goes_only_by_a_look_at_it() {
    use std::os::unix::fs::PermissionsExt;
    let of_other = version_of_another_name();
    for case in ["another name", "a later form", "damaged", "not read"] {
        let zoned = Zoned::held_plain();
        zoned.leaves_a_receipt();
        zoned.keys.fail("retire", STEP, usize::MAX);
        let server = zoned.start();
        assert!(zoned.disk.is_open(), "{case}");
        assert_eq!(zoned.disk.files(), (false, false), "{case}");
        let mut octets = of_other.clone();
        // The form follows the eight octets of the magic, and the checksum covers each octet after it.
        match case {
            "a later form" => octets[9] += 1,
            "damaged" => octets[40] ^= 0xff,
            _ => {}
        }
        zoned.puts_a_version(&octets);
        zoned.keys.heal();
        let path = zoned.disk.path(Which::Committed);
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&path, mode).unwrap();
        };
        if case == "not read" {
            mode(0o000);
            // The mode does not stop root.
            if std::fs::read(&path).is_err() {
                server.manager.settle_signing(at(95));
                assert!(zoned.disk.is_open());
                assert_eq!(zoned.keys.loaded(), [CURRENT]);
            }
            mode(0o600);
        }
        let log = crate::testing::logged(|| {
            for pass in 96..99 {
                server.manager.settle_signing(at(pass));
            }
        });
        assert!(!zoned.disk.is_open(), "{case}");
        assert_eq!(zoned.keys.names(), [RETIRED], "{case}");
        assert_eq!(server.ended_as("leave"), applied(), "{case}");
        let there = std::fs::read(&path).ok();
        match case {
            "damaged" => assert_eq!(there, None, "{case}"),
            _ => {
                assert_eq!(there, Some(octets), "{case}");
                let said = log.matches("nothing says that they are its own").count();
                assert_eq!(said, 1, "{case}: {log}");
            }
        }
    }
}
