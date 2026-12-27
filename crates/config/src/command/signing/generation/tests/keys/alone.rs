//! A key file for a zone with no signing policy: what the zone does while the change is open, what waits
//! for it, and what each stop leaves.

use signer::SigningAlgorithm;

use super::super::faults::{let_proofs, stop_proofs};
use super::super::thaws::{thaw, try_freeze};
use super::brought::Bare;
use super::imports::{Pem, has_key};
use super::leaves::{facts, plain_serial};
use super::on::{ed25519, on, other_file};
use super::*;
use crate::command::signing::debt;
use crate::command::signing::import::KeyImported;
use crate::command::signing::on::{KeyOutcome, SignOnError};
use crate::command::{Freeze, ThawSerial};

/// The `zone.toml` of a zone that takes updates.
const OPEN: &str = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n\
                    [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"example.test\", \
                    \"*.example.test\"]\ntypes = [\"*\"]\n";

fn new_key() -> Pem {
    Pem::of(&octets_of(&new_file(APEX, 1)))
}

fn says_open<T: std::fmt::Debug>(done: Result<T, CommandError>, case: &str) {
    let is_open =
        matches!(&done, Err(CommandError::NotSettled { command }) if command.as_str() == "k");
    assert!(is_open, "{case}: {done:?}");
}

fn is_waiting(done: &Result<KeyImported, SignOnError>) -> bool {
    matches!(
        done,
        Err(SignOnError::Command(CommandError::NotSettled { command })) if command.as_str() == "k"
    )
}

impl Bare {
    /// The key is in place, the zone answers with no signature, and nothing is left of the change.
    fn has(&self, server: &Server, key: &Pem, case: &str) {
        assert!(has_key(&self.keys, CURRENT, key), "{case}");
        assert!(self.keys.octets(NEXT).is_none(), "{case}");
        assert!(plain_serial(server).is_ok(), "{case}");
        assert!(facts(&self.disk).holds.is_empty(), "{case}");
        assert_eq!(served_key_of(&self.disk), None, "{case}");
        assert!(!self.disk.is_open(), "{case}");
    }
}

/// A zone with no policy gets the key file, answers as before, and a repeat and a start change nothing.
/// The file of before has a retired name. Turning signing on takes the key that waits, where the caller
/// asks for its algorithm.
/// Breaks: the change signs. The file of before goes. The zone gets a new key at `on`.
#[test]
fn a_key_waits_for_a_policy() {
    let edwards = Pem::of(&other_file(NewKeyAlgorithm::Ed25519));
    for (has_file, key, algorithm) in [
        (false, new_key(), None),
        (true, new_key(), None),
        (true, edwards, Some(SigningAlgorithm::Ed25519)),
    ] {
        let case = format!("{has_file}, {algorithm:?}");
        let zone = Bare::new(has_file);
        let old = zone.keys.octets(CURRENT);
        let server = zone.start();
        let serial = server.serves();
        let done = server.import_with("k", &key, algorithm).unwrap();
        let KeyOutcome::Made { retired, .. } = &done.key else {
            panic!("{case}: {done:?}");
        };
        let kept = retired.as_ref().map(|name| zone.keys.octets(name).unwrap());
        assert!(kept == old, "{case}");
        zone.has(&server, &key, &case);
        assert_eq!(server.serves(), serial, "{case}");
        assert_eq!(server.import_with("k", &key, algorithm).unwrap(), done);
        let again = server.import_with("again", &key, algorithm).unwrap();
        assert_eq!(again.key, KeyOutcome::InPlaceBefore, "{case}");
        drop(server);
        let server = zone.start();
        zone.has(&server, &key, &case);
        assert_eq!(server.import_with("k", &key, algorithm).unwrap(), done);

        let ask = match algorithm {
            None => on(),
            Some(_) => {
                let refused = server.on("on", &on()).unwrap_err();
                let is_other = matches!(refused, SignOnError::OtherKeys { .. });
                assert!(is_other, "{case}: {refused}");
                ed25519()
            }
        };
        let turned = server.on("on", &ask).unwrap();
        assert_eq!(turned.key, KeyOutcome::InPlaceBefore, "{case}");
        assert!(server.zone().signed().is_some(), "{case}");
        assert!(has_key(&zone.keys, CURRENT, &key), "{case}");
    }
}

/// While the step is open the zone answers, takes an update, a freeze and a thaw, and nothing says that a
/// signing of it ended. A save of its policy, turning signing on, an override and another import are refused
/// with the command. All of it holds after a restart too, and then the step ends.
/// Breaks: the open change is a cause to stop the name. The row waits for the change. A freeze waits for
/// the change, or for its row. An override says only that the zone has no hold.
#[test]
fn a_zone_goes_on_while_its_key_file_waits() {
    for restarts in [false, true] {
        let case = format!("{restarts}");
        let zone = Bare::new(false);
        let mut server = zone.start();
        server.save("open", replace(META, OPEN)).unwrap();
        let key = new_key();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_waiting(&server.import("k", &key)), "{case}");
        if restarts {
            drop(server);
            server = zone.start();
        }
        let before = plain_serial(&server).unwrap();
        server.update_own("u1", 20).unwrap();
        let after = plain_serial(&server).unwrap();
        assert!(after > before, "{case}");
        assert_eq!(zone.disk.row(APEX).serial.value(), after, "{case}");
        let frozen = try_freeze(&server, "freeze");
        assert!(matches!(frozen, Ok(Freeze::Made(_))), "{case}: {frozen:?}");
        thaw(&server, "thaw", ThawSerial::AsWritten).unwrap();
        server.update_own("u2", 21).unwrap();
        server.update("u3", 7).unwrap();

        let owed = debt::entries(&facts(&zone.disk));
        assert!(!owed.has_files(&wire(APEX), id().as_str()), "{case}");
        assert!(!owed.is_open(|_| false), "{case}");
        assert_eq!(server.state("k"), CommandState::Received, "{case}");
        let policy = format!("{OPEN}[signing]\nenabled = true\n");
        says_open(server.save("policy", replace(META, &policy)), &case);
        let refused = server.on("on", &on()).map_err(|refused| match refused {
            SignOnError::Command(error) => error,
            other => panic!("{case}: {other}"),
        });
        says_open(refused, &case);
        let apex = Name::from_text(APEX).unwrap();
        let release = || {
            let signing = server.manager.zones().signing();
            signing.preview_override("a", &apex).unwrap_err()
        };
        let says = release().to_string();
        assert!(says.contains("the command k"), "{case}: {says}");
        assert!(is_waiting(&server.import("k2", &new_key())), "{case}");
        assert!(!server.has_row("k2"), "{case}");

        zone.keys.heal();
        assert!(server.settle().is_empty(), "{case}");
        zone.has(&server, &key, &case);
        assert!(
            matches!(release(), crate::OverrideError::NothingToEnd { .. }),
            "{case}"
        );
        assert_eq!(server.state("k"), CommandState::Activated, "{case}");
        let last = plain_serial(&server).unwrap();
        server.update_own("u4", 22).unwrap();
        drop(server);
        let server = zone.start();
        assert!(plain_serial(&server).unwrap() > last, "{case}");
    }
}

/// A save that deletes the zone, or gives its id another name, first ends the open step. Where the step
/// does not end, the save is refused with the command and changes nothing. After it, the key file still
/// has the name that it came for, so the other name signs nothing with it.
/// Break: the save goes in beside the open step.
#[test]
fn another_zone_never_gets_the_key_file() {
    for deletes in [true, false] {
        let case = format!("{deletes}");
        let zone = Bare::new(false);
        let server = zone.start();
        let key = new_key();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_waiting(&server.import("k", &key)), "{case}");
        let payload = || match deletes {
            true => Payload::Batch(vec![
                Payload::DeleteFile {
                    path: std::path::PathBuf::from(META),
                },
                Payload::DeleteFile {
                    path: std::path::PathBuf::from(RECORDS),
                },
            ]),
            false => Payload::Batch(vec![
                replace(META, &PLAIN.replace(APEX, "renamed.test")),
                replace(RECORDS, &records_at("renamed.test", 1, 9)),
            ]),
        };
        says_open(server.save("change", payload()), &case);
        assert!(plain_serial(&server).is_ok(), "{case}");
        zone.keys.heal();
        server.save("change", payload()).unwrap();
        assert_eq!(server.state("k"), CommandState::Activated, "{case}");
        assert!(has_key(&zone.keys, CURRENT, &key), "{case}");
        assert!(!zone.disk.is_open(), "{case}");
        if !deletes {
            let refused = server.on("on", &on()).unwrap_err();
            let is_foreign = matches!(refused, SignOnError::KeyRefused { .. });
            assert!(is_foreign, "{refused}");
        }
    }
}

/// A start ends the change from each step of it, with the new key file or with the old one, and the
/// answer of the command says which. A second start changes nothing.
/// Breaks: a decided change is dropped at a start. A change with no decision keeps its row.
#[test]
fn a_start_ends_a_key_file_alone_from_each_step() {
    for (at, applies) in [
        ("no decision", false),
        ("the decision", true),
        ("the retirement", true),
        ("the rename", true),
        ("the sync of the rename", true),
        ("the result", true),
    ] {
        for has_file in [false, true] {
            let case = format!("{at}, {has_file}");
            let zone = Bare::new(has_file);
            let old = zone.keys.octets(CURRENT);
            let server = zone.start();
            let serial = server.serves();
            match at {
                "no decision" => {
                    stop_proofs(&zone.disk, None);
                    server.store(state::SerialWitness::fail_next_write);
                }
                "the decision" => {
                    stop_proofs(&zone.disk, None);
                    server.store(state::SerialWitness::fail_next_write_after_commit);
                }
                "the retirement" if !has_file => continue,
                "the retirement" => zone.keys.fail("retire", STEP, usize::MAX),
                "the rename" => zone.keys.fail("commit", STEP, usize::MAX),
                "the sync of the rename" => zone.keys.fail_the_sync(),
                _ => stop_ledger(&zone.disk),
            }
            let key = new_key();
            assert!(is_waiting(&server.import("k", &key)), "{case}");
            drop(server);
            zone.keys.heal();
            match at {
                "the decision" | "no decision" => let_proofs(&zone.disk),
                "the result" => zone.disk.outside("DROP TRIGGER no_end"),
                _ => {}
            }
            for start in ["first", "second"] {
                let server = zone.start();
                let done = server.import("k", &key);
                match (applies, &done) {
                    (true, Ok(done)) => {
                        let KeyOutcome::Made { retired, .. } = &done.key else {
                            panic!("{case}: {done:?}");
                        };
                        zone.has(&server, &key, &case);
                        let kept = retired.as_ref().map(|name| zone.keys.octets(name).unwrap());
                        assert!(kept == old, "{case}, {start}");
                    }
                    (
                        false,
                        Err(SignOnError::Command(CommandError::AlreadyFailed { problem, .. })),
                    ) => {
                        assert!(!problem.is_empty());
                        assert!(zone.keys.octets(CURRENT) == old, "{case}, {start}");
                        assert!(zone.keys.octets(NEXT).is_none(), "{case}, {start}");
                    }
                    _ => panic!("{case}, {start}: {done:?}"),
                }
                assert_eq!(server.serves(), serial, "{case}, {start}");
                assert!(!zone.disk.is_open(), "{case}, {start}");
            }
        }
    }
}

/// Another key file that a person put in place meanwhile ends the change. That file stays, the zone
/// answers on, and nothing holds its name.
/// Break: the conflict puts a hold on the name.
#[test]
fn another_key_file_in_place_holds_no_free_name() {
    let zone = Bare::new(false);
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_waiting(&server.import("k", &new_key())));
    let other = octets_of(&new_file(APEX, 7));
    zone.keys.heal();
    zone.keys.put(CURRENT, other.clone());
    assert!(server.settle().is_empty());
    let done = server.import("k", &new_key());
    assert!(done.is_err());
    assert_eq!(server.state("k"), CommandState::Failed);
    assert!(plain_serial(&server).is_ok());
    assert!(facts(&zone.disk).holds.is_empty());
    assert!(zone.keys.octets(CURRENT) == Some(other));
    drop(server);
    assert!(plain_serial(&zone.start()).is_ok());
}

/// A restore ends the open step between the two renames. The name is not held, the old key file has its
/// retired name, no other one is in place, and the answer says that nothing is known. A new import works.
/// Break: a start puts the prepared file in place for the ended change.
#[test]
fn a_restore_between_the_renames_leaves_the_old_file_retired() {
    let zone = Bare::new(true);
    let old = zone.keys.octets(CURRENT);
    let server = zone.start();
    let key = new_key();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_waiting(&server.import("k", &key)));
    drop(server);
    zone.keys.heal();
    zone.disk.outside(
        "UPDATE signing_targets SET state = 'failed', problem = 'a restore ended it';
         UPDATE signing_decisions SET ended_at = 1, result = 'void', made = NULL",
    );
    for start in ["first", "second"] {
        let server = zone.start();
        assert!(plain_serial(&server).is_ok(), "{start}");
        assert!(zone.keys.octets(CURRENT).is_none(), "{start}");
        let names = zone.keys.names().into_iter();
        let retired: Vec<_> = names
            .filter(|name| RetiredName::new(name).is_some())
            .collect();
        assert_eq!(retired.len(), 1, "{start}");
        assert!(zone.keys.octets(&retired[0]) == old, "{start}");
        let problem = server.row("k").problem.unwrap();
        assert!(problem.contains("a restore ended"), "{start}: {problem}");
        assert!(!zone.disk.is_open(), "{start}");
    }
    let server = zone.start();
    server.import("again", &key).unwrap();
    zone.has(&server, &key, "again");
}
