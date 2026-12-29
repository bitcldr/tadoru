//! A key file for a zone with no signing policy: what the zone does while the change is open, what waits
//! for it, and what each stop leaves.

use std::panic::{AssertUnwindSafe, catch_unwind};

use signer::{KeyRole, RolloverState, SigningAlgorithm};

use super::super::faults::{let_proofs, stop_proofs};
use super::super::rounds::new_zone_of;
use super::super::thaws::{thaw, try_freeze};
use super::brought::{Bare, a_record_names_the_next};
use super::imports::{Pem, has_key};
use super::leaves::{facts, plain_serial};
use super::on::{ed25519, on, other_file};
use super::*;
use crate::command::signing::debt;
use crate::command::signing::import::{Brought, KeyImported};
use crate::command::signing::on::{KeyOutcome, SignOnError};
use crate::command::signing::preview::OfferedWay;
use crate::command::{Freeze, ThawSerial};

/// The `zone.toml` of a zone that takes updates.
const OPEN: &str = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n\
                    [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"example.test\", \
                    \"*.example.test\"]\ntypes = [\"*\"]\n";

pub(super) fn new_key() -> Pem {
    Pem::of(&octets_of(&new_file(APEX, 1)))
}

/// The zone file `meta` of `example.test` with another name, and its records at that name.
pub(super) fn renames(meta: &str) -> Payload {
    Payload::Batch(vec![
        replace(META, &meta.replace(APEX, "renamed.test")),
        replace(RECORDS, &records_at("renamed.test", 1, 9)),
    ])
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
            false => renames(PLAIN),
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
/// answer of the command says which. A second start changes nothing. At each step the row of the command or
/// its decision names the prepared key file, or that file is a part of one, so a start takes it away.
/// Breaks: the file comes before its row. A decided change is dropped at a start. A change with no decision keeps its row.
#[test]
fn a_start_ends_a_key_file_alone_from_each_step() {
    for (at, applies) in [
        ("the row", false),
        ("a part of the file", false),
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
            // A name that is served signed lets each start look at the prepared key files.
            server.save("new", new_zone_of(&zone.disk)).unwrap();
            let serial = server.serves();
            match at {
                "the row" => zone
                    .keys
                    .before("prepare", || panic!("the crash of the test")),
                "no decision" | "a part of the file" => {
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
            let done = catch_unwind(AssertUnwindSafe(|| server.import("k", &key)));
            assert!(done.is_err() || is_waiting(&done.unwrap()), "{case}");
            let has_next = zone.keys.octets(NEXT).is_some();
            if has_next {
                let is_named = a_record_names_the_next(&server, &zone.disk, &zone.keys);
                assert!(is_named, "{case}");
            }
            let late = ["the row", "the sync of the rename", "the result"];
            assert_eq!(has_next, !late.contains(&at), "{case}");
            drop(server);
            zone.keys.heal();
            if at == "a part of the file" {
                let whole = zone.keys.octets(NEXT).unwrap();
                zone.keys.put(NEXT, whole[..whole.len() / 2].to_vec());
            }
            match at {
                "the decision" | "no decision" | "a part of the file" => let_proofs(&zone.disk),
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

/// Another whole key file at the place of the prepared one ends the change, and it can be the last copy of
/// its keys. It stays with each octet, after the change and after two starts that sweep the key files of the
/// signed zones. The next import is refused and names the file.
/// Breaks: the ended change deletes a file that it did not make. The sweep at a start deletes it.
#[test]
fn another_prepared_key_file_of_a_free_name_stays() {
    for has_file in [false, true] {
        let zone = Bare::new(has_file);
        let server = zone.start();
        server.save("new", new_zone_of(&zone.disk)).unwrap();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_waiting(&server.import("k", &new_key())), "{has_file}");
        let other = octets_of(&new_file(APEX, 7));
        zone.keys.heal();
        zone.keys.put(NEXT, other.clone());
        assert!(server.settle().is_empty(), "{has_file}");
        assert_eq!(server.state("k"), CommandState::Failed, "{has_file}");
        assert!(zone.keys.octets(NEXT) == Some(other.clone()), "{has_file}");
        let refused = server.import("k2", &new_key()).unwrap_err().to_string();
        for word in [
            "secrets/dnssec/example-test/keys.toml.next",
            "stop the server",
            "keep it",
        ] {
            assert!(refused.contains(word), "{word}: {refused}");
        }
        drop(server);
        for start in ["first", "second"] {
            let mut server = None;
            let logs = crate::testing::logged(|| server = Some(zone.start()));
            assert!(
                logs.contains("a prepared key file stays"),
                "{start}: {logs}"
            );
            assert!(zone.keys.octets(NEXT) == Some(other.clone()), "{start}");
            assert!(plain_serial(&server.unwrap()).is_ok(), "{start}");
        }
    }
}

/// The zone gets another name after the look that the right was asked for, and the change looks again. The
/// key does not go to that name.
/// Break: the name is no part of what the import does.
#[test]
fn an_import_follows_no_other_name() {
    let zone = Bare::new(false);
    let server = zone.start();
    let key = new_key().import();
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let key = key.key(algorithm, KeyRole::Csk, RolloverState::Active);
    let brought = Brought {
        public: key.unwrap().key().dnskey().clone(),
        algorithm,
        may_replace: true,
    };
    let look = || {
        let _applying = server.manager.hold_plain();
        let of = Payload::Set {
            path: std::path::PathBuf::from(META),
            setting: String::from("signing.enabled"),
            value: String::from("true"),
        };
        server.manager.way_of_import(&id(), &brought, &of)
    };
    let still = |way| {
        let moved = std::cell::RefCell::new(None);
        let same = server.manager.still(&id(), way, look(), &moved);
        assert_eq!(same.is_err(), moved.borrow().is_some());
        moved.into_inner()
    };
    let way = look().unwrap();
    assert!(still(&way).is_none());
    server.save("rename", renames(PLAIN)).unwrap();
    let moved = still(&way);
    assert!(matches!(moved, Some(SignOnError::Moved(_))), "{moved:?}");
}

/// A restore that did not finish can hold a name that was never served signed, because its key file can be
/// of the archive. The way out: the zone asks for signing, and then a person ends the hold.
/// Break: a hold with no last version never ends.
#[test]
fn a_held_name_with_no_table_has_a_way_out() {
    let zone = Bare::new(true);
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    let apex = Name::from_text(APEX).unwrap();
    let serve = || {
        let shown = server
            .manager
            .zones()
            .signing()
            .preview_override("a", &apex);
        let mut ways = shown.unwrap().ways.into_iter();
        ways.find(|(way, _)| *way == state::OverrideWay::Serve)
            .unwrap()
            .1
    };
    let closed = serve();
    assert!(matches!(closed, OfferedWay::Closed { .. }), "{closed:?}");
    server
        .save("policy", replace(META, &signed_for(14)))
        .unwrap();
    let OfferedWay::Open { ask, .. } = serve() else {
        panic!("{:?}", serve());
    };
    let name = CommandId::new("serve").unwrap();
    let origin = crate::command::ChangeOrigin::Api {
        user: String::from("a"),
    };
    let socket = crate::command::Authority::Socket;
    let by = (origin, socket, tadoru_core::Acting::server());
    let signing = server.manager.zones().signing();
    signing
        .release_hold(&name, ("a", &by), &apex, &ask)
        .unwrap();
    assert!(facts(&zone.disk).holds.is_empty());
    assert!(server.zone().signed().is_some());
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
