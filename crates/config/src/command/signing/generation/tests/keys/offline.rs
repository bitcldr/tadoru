//! The import of a key with the server stopped: what it changes, what it leaves to a start, and what a
//! start makes of a cut.

use state::{NewOverride, OverrideWay};
use tadoru_core::rights::Authority;

use super::super::faults::{let_proofs, stop_proofs};
use super::super::rounds::create;
use super::super::thaws::{thaw, try_freeze};
use super::super::unsigned::OPEN;
use super::alone::{new_key, renames};
use super::brought::Bare;
use super::firsts::First;
use super::imports::{Pem, asked, has_key, import_by, says_import};
use super::leaves::{Permitted, facts};
use super::on::{on, with_new_key};
use super::*;
use crate::command::applying::Purpose;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::import::KeyImported;
use crate::command::signing::on::{KeyOutcome, SignChoice, SignOn, SignOnError, TurnedOn};
use crate::command::signing::rollover::NotRolled;
use crate::command::witness::tests::offline;
use crate::command::{Freeze, Thaw, ThawSerial};

/// The tables of the serial witness.
const WITNESS: &[&str] = &[
    "store",
    "witness",
    "applied",
    "quarantine",
    "uncovered",
    "rekey_pending",
    "signing_targets",
    "signing_decisions",
    "signing_waits",
    "signing_servers",
    "signing_parent",
    "signing_holds",
    "served_signed",
];

type Done = Result<KeyImported, SignOnError>;

/// A manager of the command line on `disk`, with no server.
struct Stopped(ConfigManager);

impl Stopped {
    fn on(disk: &Disk, keys: &Store) -> Self {
        let manager = ConfigManager::open(&roots_of(&disk.dir)).unwrap();
        let keys = keys.clone();
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(keys.clone())));
        manager.set_wall_clock_for_tests(|| NOW + 50);
        Self(manager)
    }

    fn import(&self, name: &str, key: &Pem) -> Done {
        let by = (
            ChangeOrigin::Api {
                user: String::from("a"),
            },
            Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let name = CommandId::new(name).unwrap();
        let import = says_import(key, &asked());
        self.0.stopped().import_key(&name, &by, import)
    }

    /// A refusal that leaves each key file and no row.
    fn refuses(&self, keys: &Store, key: &Pem, case: &str) -> SignOnError {
        let files = || {
            let names = keys.names().into_iter();
            names
                .map(|name| (keys.identity(&name), name))
                .collect::<Vec<_>>()
        };
        let before = files();
        let refused = self.import("refused", key).expect_err(case);
        assert!(files() == before, "{case}: {refused}");
        let id = CommandId::new("refused").unwrap();
        assert!(self.0.control.get(&id).unwrap().is_none(), "{case}");
        refused
    }
}

fn is_open(done: &Done) -> bool {
    matches!(
        done,
        Err(SignOnError::Command(CommandError::NotSettled { command })) if command.as_str() == "k"
    )
}

/// A zone with no policy and a held name get the key file with the server stopped. The file of before has
/// a retired name with each octet. The next start changes nothing of it, and a repeat gets one answer with
/// and with no server.
/// Breaks: the import needs a server. The file of before goes.
#[test]
fn a_stopped_server_takes_a_key() {
    for (is_held, place) in [
        (false, None),
        (false, Some(octets_of(&new_file(APEX, 9)))),
        (true, None),
        (true, Some(octets_of(&new_file(APEX, 9)))),
    ] {
        let case = format!("{is_held}, {}", place.is_some());
        let (bare, zoned) = (Bare::new(false), Zoned::new());
        if is_held {
            drop(zoned.start());
            hold(&zoned.disk.dir, APEX);
        }
        let (disk, keys) = match is_held {
            true => (&zoned.disk, &zoned.keys),
            false => (&bare.disk, &bare.keys),
        };
        keys.take(CURRENT);
        if let Some(place) = place.clone() {
            keys.put(CURRENT, place);
        }
        let key = new_key();
        let stopped = Stopped::on(disk, keys);
        let done = stopped.import("k", &key).unwrap();
        let KeyOutcome::Made { retired, .. } = &done.key else {
            panic!("{case}: {done:?}");
        };
        let kept = retired.as_ref().map(|name| keys.octets(name).unwrap());
        assert!(kept == place, "{case}");
        assert_eq!(stopped.import("k", &key).unwrap(), done, "{case}");
        let again = stopped.import("again", &key).unwrap();
        assert_eq!(again.key, KeyOutcome::InPlaceBefore, "{case}");
        drop(stopped);
        for start in ["first", "second"] {
            let server = match is_held {
                true => zoned.start(),
                false => bare.start(),
            };
            assert!(has_key(keys, CURRENT, &key), "{case}, {start}");
            assert!(keys.octets(NEXT).is_none(), "{case}, {start}");
            assert_eq!(
                import_by(&server.manager, "k", &key, &asked()).unwrap(),
                done
            );
            assert_eq!(facts(disk).holds.is_empty(), !is_held, "{case}, {start}");
            assert!(!disk.is_open(), "{case}, {start}");
        }
    }
}

/// A command that is cut at each step of the change leaves a state that the next start ends: the new key
/// file or the old one, and the row says which. Another stopped import before that start changes nothing.
/// Breaks: a decided change is not taken by the start. The stopped import goes in beside the open one.
#[test]
fn a_start_ends_a_stopped_import_from_each_step() {
    for (at, applies) in [
        ("no decision", false),
        ("the decision", true),
        ("the retirement", true),
        ("the rename", true),
    ] {
        let zone = Bare::new(true);
        let old = zone.keys.octets(CURRENT);
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        stopped.0.hold_witness_stopped().unwrap();
        match at {
            "no decision" => {
                stop_proofs(&zone.disk, None);
                on_store_of(&stopped.0, state::SerialWitness::fail_next_write);
            }
            "the decision" => {
                stop_proofs(&zone.disk, None);
                on_store_of(
                    &stopped.0,
                    state::SerialWitness::fail_next_write_after_commit,
                );
            }
            "the retirement" => zone.keys.fail("retire", STEP, usize::MAX),
            _ => zone.keys.fail("commit", STEP, usize::MAX),
        }
        let key = new_key();
        assert!(is_open(&stopped.import("k", &key)), "{at}");
        drop(stopped);
        zone.keys.heal();
        if matches!(at, "no decision" | "the decision") {
            let_proofs(&zone.disk);
        }
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let refused = stopped.refuses(&zone.keys, &new_key(), at);
        assert!(
            matches!(refused, SignOnError::StartFirst(_)),
            "{at}: {refused}"
        );
        assert!(is_open(&stopped.import("k", &key)), "{at}");
        drop(stopped);

        let server = zone.start();
        let done = import_by(&server.manager, "k", &key, &asked());
        assert_eq!(done.is_ok(), applies, "{at}: {done:?}");
        assert_eq!(has_key(&zone.keys, CURRENT, &key), applies, "{at}");
        let names = zone.keys.names();
        assert!(
            names.iter().any(|name| zone.keys.octets(name) == old),
            "{at}"
        );
        assert!(zone.keys.octets(NEXT).is_none(), "{at}");
        assert!(!zone.disk.is_open(), "{at}");
        drop(server);
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        stopped.import("k2", &new_key()).unwrap();
    }
}

/// What only a start ends refuses the import before its row: a command of the zone, of a revision or of no
/// known end in the ledger, a step at another name of the same zone, and old files of an ended signing. A
/// command of another zone does not. A store that no start made is refused too.
/// Breaks: each look left out. The name of the zone alone counts.
#[test]
fn what_waits_for_a_start_refuses_the_import() {
    let zone = Bare::new(false);
    let api = ChangeOrigin::Api {
        user: String::from("a"),
    };
    let acting = tadoru_core::Acting::server();
    for (case, of) in [
        ("another zone", Some("other-test")),
        ("the zone", Some(id().as_str())),
        ("a revision", None),
    ] {
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let control = &stopped.0.control;
        let name = CommandId::new(case.replace(' ', "-")).unwrap();
        match of {
            Some(of) => {
                let done = control.record_without_revision(&name, &api, &acting, "x", &[of], at(5));
                done.unwrap();
            }
            None => drop(control.record(&name, &api, &acting, "x", at(5)).unwrap()),
        }
        match case {
            "another zone" => drop(stopped.import("k", &new_key()).unwrap()),
            _ => {
                let refused = stopped.refuses(&zone.keys, &new_key(), case);
                assert!(
                    matches!(refused, SignOnError::StartFirst(_)),
                    "{case}: {refused}"
                );
            }
        }
        control
            .set_state(&name, CommandState::Failed, Some("x"), at(6))
            .unwrap();
    }

    // The open step is the one of another name, and the key files have the id of the zone.
    let zone = Bare::new(false);
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&import_by(
        &server.manager,
        "k",
        &new_key(),
        &asked()
    )));
    drop(server);
    zone.keys.heal();
    zone.disk.outside(
        "UPDATE signing_targets SET apex = X'056f74686572047465737400', name = 'other.test';
         UPDATE commands SET state = 'activated', finished_at = 1 WHERE id = 'k'",
    );
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    let refused = stopped.refuses(&zone.keys, &new_key(), "the id");
    assert!(matches!(refused, SignOnError::StartFirst(_)), "{refused}");
}

/// An override of the name that has no end, and lost facts of the signing, refuse the import too.
/// Breaks: the overrides are not asked. The loss is not asked.
#[test]
fn an_open_override_and_lost_facts_refuse_the_import() {
    let zone = Bare::new(false);
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    let (command, apex) = (CommandId::new("over").unwrap(), wire(APEX));
    let new = NewOverride {
        audit: [7; 16],
        command: &command,
        apex: &apex,
        asked: OverrideWay::Serve,
        actor: "a person",
        by: &tadoru_core::Acting::socket("a person"),
        shown: "the state",
        said: "the words",
    };
    stopped.0.control.record_override(&new, at(5)).unwrap();
    let refused = stopped.refuses(&zone.keys, &new_key(), "an override");
    assert!(matches!(refused, SignOnError::StartFirst(_)), "{refused}");

    let zone = Bare::new(false);
    crate::command::signing::lost::tests::lose(&zone.disk.dir);
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    let refused = stopped.refuses(&zone.keys, &new_key(), "lost facts");
    assert!(matches!(refused, SignOnError::FactsLost(_)), "{refused}");
}

/// The key of an ended signing stays out of use with the server stopped too. The record of it waits for no
/// start, so another key comes.
/// Break: each decision that is there refuses.
#[test]
fn the_record_of_an_ended_signing_waits_for_no_start() {
    let zoned = Zoned::new();
    let own = Pem::of(&zoned.keys.octets(CURRENT).unwrap());
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    drop(server);
    let stopped = Stopped::on(&zoned.disk, &zoned.keys);
    let refused = stopped
        .refuses(&zoned.keys, &own, "the ended key")
        .to_string();
    assert!(
        refused.contains("is the one of a signing that ended"),
        "{refused}"
    );
    let key = new_key();
    stopped.import("k", &key).unwrap();
    assert!(has_key(&zoned.keys, CURRENT, &key));
}

/// The save that ended the signing changed another zone too. Its record stays for the first zone alone, so
/// the other zone waits for no start either.
/// Break: only the zone with the kept key file is free.
#[test]
fn the_record_of_an_ended_signing_holds_no_other_zone() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let (meta, records) = ("zones/b-test/zone.toml", "zones/b-test/records.zone");
    let new = Payload::Batch(vec![
        create(meta, "name = \"b.test\"\nkind = \"primary\"\n"),
        create(records, &records_at("b.test", 1, 5)),
    ]);
    server.save("new", new).unwrap();
    let permitted = Permitted::new();
    zoned
        .keys
        .fail("retire", KeyFileFault::NameTaken, usize::MAX);
    let both = Payload::Batch(vec![
        replace(META, PLAIN),
        replace(records, &records_at("b.test", 2, 6)),
    ]);
    server.save("leave", both).unwrap();
    zoned.keys.heal();
    drop((server, permitted));
    drop(zoned.start());
    let stopped = Stopped::on(&zoned.disk, &zoned.keys);
    stopped.0.hold_witness_stopped().unwrap();
    let applying = stopped.0.hold_for(Purpose::Command).unwrap();
    let (other, apex) = (ZoneId::new("b-test").unwrap(), Name::from_text("b.test"));
    let decision = applying
        .locked()
        .decision_of(&CommandId::new("leave").unwrap())
        .unwrap()
        .unwrap();
    let cleanups: Vec<_> = decision.targets.iter().map(|one| one.cleanup).collect();
    assert_eq!(cleanups.len(), 2, "{cleanups:?}");
    assert!(cleanups.contains(&state::Cleanup::Stays), "{cleanups:?}");
    let asked = applying
        .locked()
        .nothing_for_a_start(&other, &apex.unwrap());
    assert!(asked.is_ok(), "{asked:?}");
}

/// A zone with a journal takes a key as each other zone, where the journal is whole. One that is frozen,
/// also where a thaw was committed and its journal does not have it yet, and one whose journal is damaged
/// take none.
/// Breaks: a journal that no replay read refuses. A freeze is not asked. A damaged journal is one of a zone
/// at its files.
#[test]
fn a_stopped_server_reads_the_journal_of_the_zone() {
    for (is_held, case) in [
        (false, "an update"),
        (true, "an update"),
        (false, "a freeze"),
        (true, "a freeze"),
        (false, "a thaw"),
        (true, "a thaw"),
        (false, "damage"),
        (true, "damage"),
    ] {
        let zone = Bare::new(false);
        let journal = state_root(&zone.disk.dir)
            .join("zones/example-test")
            .join(zone_store::journal::FILE);
        let server = zone.start();
        server.save("open", replace(META, OPEN)).unwrap();
        server.update_own("u", 20).unwrap();
        if matches!(case, "a freeze" | "a thaw") {
            assert!(matches!(try_freeze(&server, "f"), Ok(Freeze::Made(_))));
        }
        let frozen = std::fs::read(&journal).unwrap();
        if case == "a thaw" {
            let made = thaw(&server, "t", ThawSerial::AsWritten);
            assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
        } else if case != "a freeze" && is_held {
            let policy = format!("{OPEN}[signing]\nenabled = true\n");
            // The key goes again, and a held name with its table takes another one.
            zone.keys.put(CURRENT, octets_of(&new_file(APEX, 9)));
            server.save("policy", replace(META, &policy)).unwrap();
            zone.keys.take(CURRENT);
        }
        drop(server);
        if is_held {
            hold(&zone.disk.dir, APEX);
        }
        match case {
            "a thaw" => std::fs::write(&journal, frozen).unwrap(),
            "damage" => {
                let mut octets = std::fs::read(&journal).unwrap();
                let middle = octets.len() / 2;
                octets[middle] ^= 0xff;
                std::fs::write(&journal, octets).unwrap();
            }
            _ => {}
        }
        let case = format!("{case}, {is_held}");
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        if case.starts_with("an update") {
            let key = new_key();
            stopped
                .import("k", &key)
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert!(has_key(&zone.keys, CURRENT, &key), "{case}");
            continue;
        }
        let refused = stopped.refuses(&zone.keys, &new_key(), &case);
        let fits = match &refused {
            SignOnError::Command(CommandError::Frozen(_)) => !case.starts_with("damage"),
            SignOnError::Stopped { .. } => !case.starts_with("a freeze"),
            // The table is not asked for a held name that has none.
            SignOnError::HeldImport(_) => is_held && !case.starts_with("damage"),
            _ => false,
        };
        assert!(fits, "{case}: {refused}");
    }
}

/// The steps for a held name that is frozen and has no key: the zone is thawed on the running server, which
/// needs no key for that, and only then does the stopped server take one.
/// Break: the thaw of a held name with no key is refused.
#[test]
fn a_held_name_is_thawed_before_its_key() {
    let zoned = Zoned::new();
    let server = zoned.start();
    assert!(matches!(try_freeze(&server, "f"), Ok(Freeze::Made(_))));
    drop(server);
    hold(&zoned.disk.dir, APEX);
    zoned.keys.take(CURRENT);
    let stopped = Stopped::on(&zoned.disk, &zoned.keys);
    let refused = stopped.refuses(&zoned.keys, &new_key(), "frozen");
    let is_frozen = matches!(refused, SignOnError::Command(CommandError::Frozen(_)));
    assert!(is_frozen, "{refused}");
    drop(stopped);

    let server = zoned.start();
    let made = thaw(&server, "t", ThawSerial::AsWritten);
    assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
    drop(server);
    let (stopped, key) = (Stopped::on(&zoned.disk, &zoned.keys), new_key());
    stopped.import("k", &key).unwrap();
    assert!(has_key(&zoned.keys, CURRENT, &key));
}

/// A thaw whose revision is committed and whose append failed waits for the start that appends it. The
/// journal reads as the one of a thawed zone, and the key does not come before that start.
/// Break: the thaw that waits is not asked.
#[test]
fn a_thaw_that_waits_for_a_start_refuses_the_import() {
    for is_held in [false, true] {
        let zone = Bare::new(false);
        let server = zone.start();
        assert!(matches!(try_freeze(&server, "f"), Ok(Freeze::Made(_))));
        crate::command::fail_next_thaw_append_for_tests();
        let made = thaw(&server, "t", ThawSerial::AsWritten);
        assert!(matches!(made, Ok(Thaw::Unfinished { .. })), "{made:?}");
        drop(server);
        if is_held {
            hold(&zone.disk.dir, APEX);
        }
        let apex = Name::from_text(APEX).unwrap();
        let read = |stopped: &Stopped| {
            stopped.0.hold_witness_stopped().unwrap();
            let revision = stopped.0.generations.current().unwrap().unwrap();
            let read = stopped.0.zone_of_a_start(&id(), &apex, revision);
            read.map(drop)
        };
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let refused = stopped.refuses(&zone.keys, &new_key(), "the thaw");
        match is_held {
            false => assert!(matches!(refused, SignOnError::StartFirst(_)), "{refused}"),
            // A held name with no table is refused before the look at its journal.
            true => assert!(matches!(refused, SignOnError::HeldImport(_)), "{refused}"),
        }
        let before = read(&stopped);
        assert!(
            matches!(before, Err(SignOnError::StartFirst(_))),
            "{is_held}: {before:?}"
        );
        drop(stopped);

        drop(zone.start());
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let after = read(&stopped);
        assert!(after.is_ok(), "{is_held}: {after:?}");
        if !is_held {
            let key = new_key();
            stopped.import("k", &key).unwrap();
            assert!(has_key(&zone.keys, CURRENT, &key));
        }
    }
}

/// A restore can leave the row of a name fenced, and then a start stops the zone. The key does not come
/// there, as with the running server. A held name stops anyway, and takes the key.
/// Breaks: the row is not asked. It is asked for a held name.
#[test]
fn a_fenced_row_refuses_the_key_of_a_free_name() {
    let fence = "UPDATE witness SET state = 'fenced' WHERE zone_id = 'example-test'";
    let zone = Bare::new(false);
    zone.disk.outside(fence);
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    let refused = stopped.refuses(&zone.keys, &new_key(), "free").to_string();
    assert!(refused.contains("witness-fenced: "), "{refused}");
    drop(stopped);
    let server = zone.start();
    let online = import_by(&server.manager, "k", &new_key(), &asked()).unwrap_err();
    assert_eq!(online.to_string(), refused);
    drop(server);

    let zoned = Zoned::new();
    drop(zoned.start());
    hold(&zoned.disk.dir, APEX);
    zoned.keys.take(CURRENT);
    zoned.disk.outside(fence);
    let (stopped, key) = (Stopped::on(&zoned.disk, &zoned.keys), new_key());
    stopped.import("k", &key).unwrap();
    assert!(has_key(&zoned.keys, CURRENT, &key));
}

/// With the server stopped nothing is signed. A zone that waits for its first version is refused, and so is
/// a signed zone. The calls of the running server are refused with no server.
/// Breaks: the key file comes with no version. The key that is in place already counts as an import. A
/// server takes the way of a stopped one. A step of a rollover looks at the key file with no server.
#[test]
fn a_stopped_server_signs_nothing() {
    let first = First::new((true, true));
    let own = Pem::of(&first.keys.octets(CURRENT).unwrap());
    let stopped = Stopped::on(&first.disk, &first.keys);
    for (case, key) in [("a first version", new_key()), ("the key in place", own)] {
        let refused = stopped.refuses(&first.keys, &key, case);
        assert!(
            matches!(refused, SignOnError::NeedsSignature(_)),
            "{case}: {refused}"
        );
    }
    let refused = import_by(&stopped.0, "k", &new_key(), &asked()).unwrap_err();
    assert!(matches!(refused, SignOnError::NeedsServer), "{refused}");
    // The steps of the first refusal would bring one key into a zone that asks for two.
    let split = First::new((true, false));
    let two = replace(META, &(signed_for(14) + "split_keys = true\n"));
    with_later_build(|| split.start().save("two", two)).unwrap();
    let on_split = Stopped::on(&split.disk, &split.keys);
    let refused = on_split.refuses(&split.keys, &new_key(), "two keys");
    assert!(
        matches!(refused, SignOnError::SplitKeys { .. }),
        "{refused}"
    );
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new("on").unwrap();
    let signing = stopped.0.zones().signing();
    let refused = signing.turn_on(&name, &by, &on(), at(20)).unwrap_err();
    assert!(matches!(refused, SignOnError::NeedsServer), "{refused}");

    let zoned = Zoned::new();
    drop(zoned.start());
    let stopped = Stopped::on(&zoned.disk, &zoned.keys);
    let refused = stopped.refuses(&zoned.keys, &new_key(), "a signed zone");
    assert!(matches!(refused, SignOnError::IsSigned(_)), "{refused}");
    drop(stopped);

    let first = First::new((true, false));
    let server = first.start();
    let import = says_import(&new_key(), &asked());
    let refused = server.manager.stopped().import_key(&name, &by, import);
    assert!(
        matches!(refused, Err(SignOnError::HasServer)),
        "{refused:?}"
    );
    assert!(first.keys.names().is_empty());

    hold(&zoned.disk.dir, APEX);
    let stopped = Stopped::on(&zoned.disk, &zoned.keys);
    let refused = stopped.0.zones().signing().start_zsk_rollover(&id());
    assert!(matches!(refused, Err(NotRolled::NotFree)), "{refused:?}");
    assert!(stopped.0.witness_lock().is_none());
}

/// The way out of a zone that waits for its first version: a change that takes `[signing]` out counts once it
/// is in force. An edit of the file alone does not. With the table back, the next start signs with the key.
/// Breaks: the way out names an edit of the file or of the configuration. The look reads the file of the
/// config root.
#[test]
fn the_table_goes_before_a_stopped_import() {
    let first = First::new((true, false));
    let file = first.disk.dir.path().join("config").join(META);
    let signed = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, PLAIN).unwrap();
    let stopped = Stopped::on(&first.disk, &first.keys);
    let refused = stopped.refuses(&first.keys, &new_key(), "the file alone");
    assert!(
        matches!(refused, SignOnError::NeedsSignature(_)),
        "{refused}"
    );
    let said = refused.to_string();
    assert!(
        said.contains("tadoru zone signing off example-test")
            && said.contains("tadoru zone signing on example-test --algorithm")
            && !said.contains("tadoru config"),
        "{said}"
    );
    std::fs::write(&file, signed).unwrap();
    drop(stopped);

    let key = new_key();
    offline(&first.disk.dir, NOW + 40, |manager| {
        manager
            .submit(command("out", replace(META, PLAIN)), at(40))
            .unwrap();
    });
    let stopped = Stopped::on(&first.disk, &first.keys);
    stopped.import("k", &key).unwrap();
    drop(stopped);
    assert!(has_key(&first.keys, CURRENT, &key));
}

/// The ledger that does not read after the key file is in its place gives the error of a store, which does
/// not say that nothing changed. The key is there, and a start ends the change.
/// Break: the error is the one of a refusal.
#[test]
fn a_ledger_that_does_not_read_after_the_key_is_no_refusal() {
    let zone = Bare::new(false);
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    let file = state_root(&zone.disk.dir).join(state::STATE_FILE);
    zone.keys.before("commit", move || {
        let connection = rusqlite::Connection::open(file).unwrap();
        connection
            .execute_batch("UPDATE commands SET received_at = 'x' || received_at WHERE id = 'k'")
            .unwrap();
    });
    let key = new_key();
    let done = stopped.import("k", &key);
    assert!(
        matches!(done, Err(SignOnError::Command(CommandError::Storage(_)))),
        "{done:?}"
    );
    assert!(has_key(&zone.keys, CURRENT, &key));
    drop(stopped);
    zone.disk.outside(
        "UPDATE commands SET received_at = CAST(substr(received_at, 2) AS INTEGER) WHERE id = 'k'",
    );
    let server = zone.start();
    assert!(has_key(&zone.keys, CURRENT, &key));
    assert_eq!(server.state("k"), CommandState::Activated);
    assert!(!zone.disk.is_open());
}

/// With the server stopped, no rollback deletes a zone whose key file waits for its place, gives its id
/// another name or changes its files. One of another zone goes on beside the open step, because that can be
/// what lets the server start, also where the files of the other zone are damaged. Once a start ended the
/// step, each one goes through.
/// Breaks: the rollback goes in beside the open step. An open step holds each rollback. The files of the
/// other zone are read. Damage in the files of the zone says that they are the same.
#[test]
fn a_stopped_rollback_waits_for_the_key_file_of_its_zone() {
    let zone = Bare::new(false);
    let server = zone.start();
    let revision = |name: &str, payload: Payload| {
        let done = server.save(name, payload);
        done.unwrap_or_else(|error| panic!("{name}: {error}"));
        server.live.revision()
    };
    let renamed = revision("rename", renames(PLAIN));
    let files = [META, RECORDS].map(|path| Payload::DeleteFile { path: path.into() });
    let deleted = revision("delete", Payload::Batch(files.into()));
    let own = |note: &str| format!("{PLAIN}{note}");
    let noted = revision(
        "create",
        Payload::Batch(vec![
            create(META, &own("# a note\n")),
            create(RECORDS, &records_at(APEX, 9, 9)),
        ]),
    );
    let own = revision("own", replace(META, &own("")));
    let lab = format!("{LAB}# a note\n");
    let current = revision("lab", replace("zones/lab-test/zone.toml", &lab));
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.import("k", &new_key())));
    drop(server);
    zone.keys.heal();
    let back = |name: &str, to| {
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let done = stopped
            .0
            .submit(command(name, Payload::Rollback { to }), at(60));
        let id = CommandId::new(name).unwrap();
        (done, stopped.0.control.get(&id).unwrap().is_some())
    };
    let cases = [("renamed", renamed), ("deleted", deleted), ("noted", noted)];
    for (case, to) in cases {
        let (done, has_row) = back("back", to);
        let is_open = matches!(
            &done,
            Err(CommandError::NotSettled { command }) if command.as_str() == "k"
        );
        assert!(is_open && !has_row, "{case}: {done:?}");
    }
    // Two generations can have one file, and only the running one gets the damage.
    let put_anew = |path: &std::path::Path, octets: &[u8]| {
        std::fs::remove_file(path).unwrap();
        std::fs::write(path, octets).unwrap();
    };
    let running = state_root(&zone.disk.dir)
        .join(crate::generation::DIRECTORY)
        .join(current.to_string());
    let damaged = |path: &str| {
        let path = running.join(path);
        let whole = std::fs::read(&path).unwrap();
        put_anew(&path, b"name = 7");
        (path, whole)
    };
    let (path, whole) = damaged(META);
    let (done, has_row) = back("lab-back", own);
    let is_open = matches!(&done, Err(CommandError::NotSettled { .. }));
    assert!(is_open && !has_row, "{done:?}");
    put_anew(&path, &whole);
    damaged("zones/lab-test/records.zone");
    let (done, _) = back("lab-back", own);
    done.unwrap();
    assert!(zone.disk.is_open());
    let server = zone.start();
    assert_eq!(server.state("k"), CommandState::Activated);
    assert!(!zone.disk.is_open());
    drop(server);
    for (case, to) in cases {
        let (done, _) = back(case, to);
        done.unwrap_or_else(|error| panic!("{case}: {error}"));
    }
}

/// A state root with no serial witness does not say whether the name is held, and only a start makes that
/// store. A command makes none.
/// Break: a root with no witness is one with a free name.
#[test]
fn a_root_with_no_witness_takes_no_key() {
    let zone = Bare::new(false);
    let drops: Vec<_> = WITNESS
        .iter()
        .map(|table| format!("DROP TABLE IF EXISTS \"{table}\";"))
        .collect();
    zone.disk.outside(&format!(
        "PRAGMA foreign_keys = OFF; {} DELETE FROM schema_parts WHERE part = 'serials';",
        drops.concat()
    ));
    for case in ["first", "second"] {
        let stopped = Stopped::on(&zone.disk, &zone.keys);
        let refused = stopped.refuses(&zone.keys, &new_key(), case).to_string();
        assert!(refused.contains("start the server once"), "{refused}");
    }
}

impl Stopped {
    fn turn_on(&self, name: &str, asks: &SignOn) -> Result<TurnedOn, SignOnError> {
        let by = (
            crate::command::tests::by_hand(),
            Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let name = CommandId::new(name).unwrap();
        self.0.stopped().turn_on(&name, &by, asks, at(50))
    }
}

/// A held name gets a new key with the server stopped, and the hold, the table and the file of before stay.
/// A change that is cut waits for a start, which ends it. No other name gets a key, because a stopped server
/// signs nothing.
/// Breaks: a name that is not held gets the key file with no version. The hold ends.
#[test]
fn a_stopped_server_makes_a_key_in_a_hold_alone() {
    for cut in ["", "retire", "commit"] {
        let zoned = Zoned::new();
        drop(zoned.start());
        let refuses = |asks: &SignOn| {
            let before = zoned.keys.names();
            let stopped = Stopped::on(&zoned.disk, &zoned.keys);
            let refused = stopped.turn_on("refused", asks).unwrap_err();
            assert!(zoned.keys.names() == before, "{refused}");
            let row = stopped.0.control.get(&CommandId::new("refused").unwrap());
            assert!(row.unwrap().is_none(), "{refused}");
            refused
        };
        let refused = refuses(&with_new_key());
        assert!(matches!(refused, SignOnError::NeedsServer), "{refused}");
        hold(&zoned.disk.dir, APEX);
        let refused = refuses(&with_new_key());
        assert!(
            matches!(refused, SignOnError::HeldOwnKey { .. }),
            "{refused}"
        );
        let old = octets_of(&new_file(APEX, 9));
        zoned.keys.put(CURRENT, old.clone());
        let refused = refuses(&on());
        assert!(matches!(refused, SignOnError::IsHeld { .. }), "{refused}");
        let other = SignOn {
            signature_days: SignChoice::Is(41),
            ..with_new_key()
        };
        let refused = refuses(&other);
        assert!(matches!(refused, SignOnError::HeldTable(_)), "{refused}");
        // No command brings the table back, so the refusal names the write of the settings.
        let said = refused.to_string();
        assert!(said.contains("send PATCH /api/zones/"), "{said}");
        assert!(!said.contains("tadoru config"), "{said}");

        let stopped = Stopped::on(&zoned.disk, &zoned.keys);
        if !cut.is_empty() {
            zoned.keys.fail(cut, STEP, usize::MAX);
        }
        let done = stopped.turn_on("k", &with_new_key());
        assert_eq!(done.is_ok(), cut.is_empty(), "{cut}: {done:?}");
        drop(stopped);
        zoned.keys.heal();
        if !cut.is_empty() {
            let refused = refuses(&with_new_key());
            assert!(matches!(refused, SignOnError::StartFirst(_)), "{refused}");
        }
        drop(zoned.start());
        assert!(!zoned.disk.is_open(), "{cut}");
        let stopped = Stopped::on(&zoned.disk, &zoned.keys);
        let ended = stopped.turn_on("k", &with_new_key()).unwrap();
        let KeyOutcome::Made { retired, .. } = &ended.key else {
            panic!("{cut}: {ended:?}");
        };
        let kept = zoned.keys.octets(retired.as_ref().unwrap()).unwrap();
        assert!(kept == old, "{cut}");
        assert!(
            done.is_err() || done.is_ok_and(|done| done == ended),
            "{cut}"
        );
        assert_eq!(facts(&zoned.disk).holds.len(), 1, "{cut}");
        assert!(zoned.keys.octets(NEXT).is_none(), "{cut}");
    }

    let zone = Bare::new(false);
    let server = zone.start();
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new("k").unwrap();
    let stopped = server.manager.stopped();
    let refused = stopped.turn_on(&name, &by, &with_new_key(), at(50));
    assert!(
        matches!(refused, Err(SignOnError::HasServer)),
        "{refused:?}"
    );
    drop(server);
    let stopped = Stopped::on(&zone.disk, &zone.keys);
    for asks in [on(), with_new_key()] {
        let refused = stopped.turn_on("k", &asks).unwrap_err();
        assert!(matches!(refused, SignOnError::NeedsServer), "{refused}");
    }
    assert!(zone.keys.names().is_empty());
}
