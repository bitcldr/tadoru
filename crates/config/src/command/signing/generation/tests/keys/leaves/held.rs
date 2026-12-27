//! The end of the signing of a held name at which no signed zone stands: what the clients, the files, the
//! facts and the audit have after each cut, in the same process and after a restart.

use state::{AuditState, NewOverride, OverrideWay};
use tadoru_core::Acting;

use super::receipt::serves;
use super::*;
use crate::command::applying::Purpose;
use crate::command::signing::ask::AskId;
use crate::command::signing::guard::tests::wide;
use crate::command::signing::leave_held::Left;
use crate::command::signing::lost::KEYS_DIR;
use crate::command::signing::preview::hooks::LOOKS;
use crate::command::signing::preview::{KeySeen, OfferedWay, OverrideError};

/// A name inside the zone of [`wide`].
const CHILD: &str = "child.wide.test";

/// End the signing of the held name `apex` as `command`, as the override of a person does it.
fn leave(manager: &ConfigManager, asked: (&str, &str), offset: i64) -> Result<Left, OverrideError> {
    leave_on(manager, asked, offset, Some)
}

/// The answer that the preview of `apex` keeps for the end of its signing, and what the preview shows.
fn offered(manager: &ConfigManager, apex: &str) -> Result<(AskId, Vec<String>), OverrideError> {
    let shown = manager.zones().signing();
    let shown = shown.preview_override("a-1", &name(apex))?;
    let mut ways = shown.ways.into_iter();
    match ways.find(|(way, _)| *way == OverrideWay::Leave).unwrap().1 {
        OfferedWay::Open { ask, .. } => Ok((ask, shown.lines)),
        OfferedWay::Closed { reason } => Err(OverrideError::Refused(reason)),
    }
}

/// [`leave`], where the permission is for the key file that `seen` gives for the one of the preview.
fn leave_on(
    manager: &ConfigManager,
    asked: (&str, &str),
    offset: i64,
    seen: impl FnOnce(KeySeen) -> Option<KeySeen>,
) -> Result<Left, OverrideError> {
    let (ask, _) = offered(manager, asked.1)?;
    leave_by(manager, asked, offset, (ask, seen))
}

/// [`leave_on`], with the answer `ask` of a preview.
fn leave_by(
    manager: &ConfigManager,
    (command, apex): (&str, &str),
    offset: i64,
    (ask, seen): (AskId, impl FnOnce(KeySeen) -> Option<KeySeen>),
) -> Result<Left, OverrideError> {
    let (command, apex) = (CommandId::new(command).unwrap(), name(apex));
    let tried = manager.hold_for_tried(Purpose::Command).unwrap();
    let locked = tried.locked();
    let taken = locked.take_kept("a-1", &apex, OverrideWay::Leave, &ask)?;
    let mut stands = locked.stands_again(&apex, &taken)?;
    let active = stands.noted.revision;
    stands.named = locked.named_at(&apex, active).unwrap();
    if let Some(named) = &stands.named {
        stands.records = locked.records_of(named, active);
    }
    let ready = locked.ready_to_leave(&stands)?;
    let seen = seen(stands.noted.key);
    let key = wire(&apex.to_string());
    let row = NewOverride {
        audit: [command.as_str().as_bytes()[0]; 16],
        command: &command,
        apex: &key,
        asked: OverrideWay::Leave,
        actor: "a-1",
        by: &Acting::session("a-1", "ann", "s-1", None),
        shown: "held",
        said: "leave it",
    };
    locked.record_release(&row, at(offset))?;
    let permission = Permission::asked(row.audit);
    let granted = locked.grant(&apex, (&command, active), stands.noted.hold, permission);
    let granted = match seen {
        Some(key) => granted.on_key(key),
        None => granted,
    };
    locked
        .leave_held(ready, granted, at(offset))
        .map_err(|error| locked.fails(&row, error.to_string(), at(offset)))
}

impl Server {
    fn leave(&self) -> Result<Left, OverrideError> {
        leave(&self.manager, ("leave", APEX), 50)
    }
}

/// The name gives no answer, and no wider zone gives one in its place.
fn is_held_back(server: &Server, apex: &str, case: &str) {
    assert_ne!(answers(&server.live, apex), "serves", "{case}");
}

/// Each thing that can stand at the name, with each word of a hold. The hold and the fact go, the clients
/// have what stands there at once, the old version is gone and the key file has its retired name. That is
/// the key file that the preview showed. The generation stays, a restart changes nothing, and the zone
/// takes an edit.
/// Breaks: the preview looks at the key file of the zone at the name first. the publication is left out. The hold stop stays with the zone. The fact stays. The files are
/// looked for only under the id of the zone at the name.
#[test]
fn a_hold_ends_with_what_stands_at_the_name() {
    for word in ["none", "node", "archive"] {
        for (way, payload, after) in ways() {
            let case = format!("{way}, {word}");
            let zoned = Zoned::held_after(payload, after, word);
            let server = zoned.start();
            is_held_back(&server, APEX, &case);
            let current = server.manager.generations.current().unwrap();
            let (_, lines) = offered(&server.manager, APEX).unwrap();
            let shows = format!("The key file at {KEYS_DIR}/{}/keys.toml reads.", id());
            assert!(
                lines.iter().any(|line| line.starts_with(&shows)),
                "{case}: {lines:?}"
            );
            let left = server.leave();
            assert!(matches!(left, Ok(Left::Done)), "{case}: {left:?}");
            zoned.ended(&server, after, &case);
            assert_eq!(
                server.manager.generations.current().unwrap(),
                current,
                "{case}"
            );
            let served = plain_serial(&server);
            server.update("u1", 7).unwrap();
            assert_eq!(plain_serial(&server), served, "{case}");
            drop(server);

            let server = zoned.start();
            zoned.ended(&server, after, &case);
            assert_eq!(plain_serial(&server), served, "{case}");
            if after == After::Zone {
                let next = served.unwrap() + 1;
                server.edit("edit", next, 11).unwrap();
                assert_eq!(plain_serial(&server), Ok(next), "{case}");
            }
        }
    }
}

/// A permission for one key file ends nothing where another one is there, or none. With the key file that
/// is there, the hold ends.
/// Break: the end of a hold does not look at the key file of the permission.
#[test]
fn a_permission_for_another_key_file_ends_no_hold() {
    let zoned = Zoned::held_plain();
    let server = zoned.start();
    let on = |command: &str, seen: fn(KeySeen) -> Option<KeySeen>| {
        leave_on(&server.manager, (command, APEX), 50, seen)
    };
    assert!(on("no-file", |_| Some(None)).is_err());
    assert!(on("other", |_| Some(Some(Ok(KeyFileId::from_octets([7; 32]))))).is_err());
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
    assert_eq!(zoned.keys.identity(CURRENT), Some(zoned.from));
    is_held_back(&server, APEX, "another key file");

    assert!(matches!(on("leave", Some), Ok(Left::Done)));
    zoned.ended(&server, After::Zone, "its key file");
}

/// The same key file is in the directory of another zone at the act. Nobody saw it there, so nothing ends,
/// and the next preview shows it.
/// Break: what the preview keeps has the key file with no directory.
#[test]
fn a_key_file_that_moved_after_the_preview_ends_no_hold() {
    let zoned = Zoned::held_plain();
    let server = zoned.start();
    std::fs::remove_file(zoned.disk.path(Which::Committed)).unwrap();
    let (ask, _) = offered(&server.manager, APEX).unwrap();
    let octets = zoned.keys.take(CURRENT).unwrap();
    zoned.keys.1.put(&ZoneId::new("moved").unwrap(), &octets);
    let left = leave_by(&server.manager, ("leave", APEX), 50, (ask, Some));
    assert!(matches!(left, Err(OverrideError::Changed)), "{left:?}");
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
    is_held_back(&server, APEX, "another directory");

    let (_, lines) = offered(&server.manager, APEX).unwrap();
    let shows = format!("The key file at {KEYS_DIR}/moved/keys.toml reads.");
    assert!(
        lines.iter().any(|line| line.starts_with(&shows)),
        "{lines:?}"
    );
}

/// How the end of a hold stops after its write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// The store proves no row.
    Proof,
    /// The serve gate cannot write its row.
    Gate,
    /// The process panics in the publication.
    Publication,
    /// The ledger does not take the end.
    Audit,
    /// The key file is not renamed.
    Key,
}

const STOPS: [Stop; 5] = [
    Stop::Proof,
    Stop::Gate,
    Stop::Publication,
    Stop::Audit,
    Stop::Key,
];

impl Zoned {
    /// A disk that also has the zone of [`wide`], with no signed zone.
    fn wide() -> Self {
        let disk = Disk::with(&wide());
        let keys = Store::of(&disk);
        let from = keys.identity(CURRENT).unwrap();
        Self {
            disk,
            keys,
            serial: 1,
            from,
        }
    }

    /// The same with a hold at [`CHILD`], which has a row and no zone.
    fn wide_with_a_held_child() -> Self {
        let zoned = Self::wide();
        hold(&zoned.disk.dir, CHILD);
        let child: String = (wire(CHILD).iter().map(|octet| format!("{octet:02x}"))).collect();
        zoned.disk.outside(&format!(
            "CREATE TEMP TABLE one AS SELECT * FROM witness WHERE name LIKE 'wide.test%';
             UPDATE one SET apex = X'{child}', name = 'child.' || name, zone_id = NULL;
             INSERT INTO witness SELECT * FROM one"
        ));
        zoned
    }

    fn stop(&self, stop: Stop, server: &Server) {
        let of_store = |name: &str, on: &str| {
            self.disk.outside(&format!(
                "CREATE TRIGGER {name} BEFORE {on}
                 BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END"
            ));
        };
        match stop {
            Stop::Proof => stop_proofs(&self.disk, None),
            Stop::Gate => of_store("no_row", "INSERT ON witness"),
            Stop::Publication => {
                let mut publishes = server.hands.publishes.lock().unwrap();
                *publishes = Some(Box::new(|| panic!("the publication of the test")));
            }
            Stop::Audit => of_store("no_audit", "UPDATE ON signing_overrides"),
            Stop::Key => self.keys.fail("retire", STEP, usize::MAX),
        }
    }

    fn goes_on(&self, stop: Stop) {
        match stop {
            Stop::Proof => let_proofs(&self.disk),
            Stop::Gate => self.disk.outside("DROP TRIGGER no_row"),
            Stop::Publication => {}
            Stop::Audit => self.disk.outside("DROP TRIGGER no_audit"),
            Stop::Key => self.keys.heal(),
        }
    }
}

/// The end of a hold stops at each of its steps. Until the clients have the end, the name gives no answer,
/// also after a new read of the store, a pass that fails again and the change of another zone. Then a pass
/// of the running server, or a start, brings it to the same end.
/// Breaks: no later try goes on with it. The name leaves the held ones with a new read of the store, or with
/// a publication that failed. The audit row waits for the key file.
#[test]
fn a_hold_that_stops_on_its_way_ends_later() {
    for stop in STOPS {
        for restarts in [false, true] {
            let case = format!("{stop:?}, {restarts}");
            let zoned = Zoned::held_plain();
            if stop == Stop::Gate {
                zoned
                    .disk
                    .outside("DELETE FROM witness WHERE name LIKE 'example.test%'");
            }
            let mut server = zoned.start();
            zoned.stop(stop, &server);
            let run = std::panic::AssertUnwindSafe(|| server.leave());
            let left = std::panic::catch_unwind(run);
            match (stop, left) {
                (Stop::Publication, left) => assert!(left.is_err(), "{case}: {left:?}"),
                (Stop::Key, Ok(Ok(Left::Done))) | (_, Ok(Ok(Left::NotSettled))) => {}
                (_, left) => panic!("{case}: {left:?}"),
            }
            if matches!(stop, Stop::Proof | Stop::Gate | Stop::Publication) {
                let received = Some((AuditState::Received, None));
                assert_eq!(server.ended_as("leave"), received, "{case}");
                is_held_back(&server, APEX, &case);
                let again = leave(&server.manager, ("second", APEX), 60);
                let waits = matches!(again, Err(OverrideError::NotSettled(_)));
                assert!(waits, "{case}: {again:?}");
                let mut held = server.manager.witness_lock();
                held.as_mut().unwrap().reload().unwrap();
                drop(held);
                is_held_back(&server, APEX, &case);
                if stop != Stop::Publication {
                    super::super::super::starts::pass(&server, 70);
                    let _ = server.update("u1", 7);
                    is_held_back(&server, APEX, &case);
                }
                // The end fails again, and a change of another zone gives the clients a new set.
                zoned.disk.outside(
                    "CREATE TRIGGER no_own BEFORE UPDATE ON witness
                     WHEN OLD.name LIKE 'example.test%' OR NEW.name LIKE 'example.test%'
                     BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
                );
                zoned.goes_on(stop);
                zoned.stop(Stop::Gate, &server);
                let lab = replace("zones/lab-test/zone.toml", &format!("{LAB}# a word\n"));
                server.save("lab", lab).unwrap();
                is_held_back(&server, APEX, &case);
                zoned.goes_on(Stop::Gate);
                if stop != Stop::Publication {
                    zoned.stop(stop, &server);
                }
                zoned.disk.outside("DROP TRIGGER no_own");
            } else {
                serves(&server, After::Zone, &case);
            }
            if stop == Stop::Key {
                let (state, says) = server.ended_as("leave").unwrap();
                assert_eq!(state, AuditState::Applied, "{case}");
                let says = says.unwrap();
                assert!(says.ends_with("Its key file is not retired yet"), "{says}");
                assert_eq!(zoned.keys.loaded(), [CURRENT], "{case}");
            }
            zoned.goes_on(stop);
            if restarts {
                drop(server);
                server = zoned.start();
            } else {
                super::super::super::starts::pass(&server, 90);
                server.manager.settle_signing(at(95));
            }
            zoned.ended(&server, After::Zone, &case);
            server.update("u2", 8).unwrap();
        }
    }
}

/// Another name stays held while the hold of one ends, and the wider zone does not answer for it. A stop
/// that this process keeps for the hold goes with it.
/// Breaks: the new set holds no name back. The kept stop comes back with the publication.
#[test]
fn only_the_hold_of_that_name_ends() {
    let zoned = Zoned::wide();
    hold(&zoned.disk.dir, CHILD);
    hold(&zoned.disk.dir, APEX);
    let server = zoned.start();
    let reason: Arc<str> = Arc::from(answers(&server.live, APEX));
    server
        .manager
        .locked_for_tests(|locked| locked.zone_book().stop_first(&id(), &reason));
    let left = server.leave();
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    serves(&server, After::Zone, "after the end");
    is_held_back(&server, CHILD, "after the end of another");
}

/// The write does not go in: the hold, the fact and each file stay, the name counts as no name on its way
/// out, the audit row fails, and a new override works.
/// Break: what stands before the write stays after it.
#[test]
fn a_write_that_did_not_go_in_ends_nothing() {
    let zoned = Zoned::held_plain();
    let server = zoned.start();
    zoned.disk.outside(
        "CREATE TRIGGER no_decision BEFORE INSERT ON signing_decisions
         BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
    );
    // The store then says that it has no decision, so the row has its end.
    let left = server.leave();
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    zoned.disk.outside("DROP TRIGGER no_decision");
    let (state, _) = server.ended_as("leave").unwrap();
    assert_eq!(state, AuditState::Failed);
    is_held_back(&server, APEX, "after the failure");
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
    assert_eq!(zoned.keys.names(), [CURRENT]);
    assert_eq!(zoned.disk.files(), (true, false));
    let left = leave(&server.manager, ("second", APEX), 70);
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    serves(&server, After::Zone, "the second one");
}

/// Files that nothing proves to be those of the name stay: the id of the row is signed at another name now,
/// and a deleted zone has no row and no key file. The signing ends all the same, and its row names no key
/// file.
/// Breaks: the id of the row is taken with no proof. An id is made up from the name.
#[test]
fn files_that_are_of_no_proven_zone_stay() {
    let zoned = Zoned::held_plain();
    zoned
        .keys
        .put(CURRENT, octets_of(&new_file("renamed.test", 1)));
    let other = zoned.keys.identity(CURRENT);
    std::fs::remove_file(zoned.disk.path(Which::Committed)).unwrap();
    {
        let server = zoned.start();
        server
            .save("renamed", super::receipt::renamed_and_signed())
            .unwrap();
        assert_eq!(answers(&server.live, "renamed.test"), "serves");
        let version = std::fs::read(zoned.disk.path(Which::Committed)).unwrap();
        let left = server.leave();
        assert!(matches!(left, Ok(Left::Done)), "{left:?}");
        assert_eq!(zoned.keys.identity(CURRENT), other);
        let now = std::fs::read(zoned.disk.path(Which::Committed)).unwrap();
        assert_eq!(now, version);
        assert_eq!(answers(&server.live, "renamed.test"), "serves");
        let ended = Some((AuditState::Applied, Some(String::from("the signing ended"))));
        assert_eq!(server.ended_as("leave"), ended);
        serves(&server, After::Nothing, "at another name");
    }

    let (_, payload, after) = ways().swap_remove(3);
    assert_eq!(after, After::Nothing);
    let zoned = Zoned::held_after(payload, after, "none");
    zoned.keys.take(CURRENT).unwrap();
    std::fs::remove_file(zoned.disk.path(Which::Committed)).unwrap();
    zoned.disk.outside(
        "DELETE FROM witness WHERE apex NOT IN (SELECT apex FROM witness WHERE name = 'lab.test')",
    );
    let server = zoned.start();
    let retired = zoned.keys.count("retire");
    let left = server.leave();
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    assert_eq!(zoned.keys.count("retire"), retired);
    serves(&server, after, "no trace");
}

/// What stands under the id of the row where nothing proves that it is of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unproven {
    /// A damaged version with no key file.
    Damaged,
    /// A version of another name, beside a key file that this build cannot read.
    OtherName,
    /// A version of the name, beside such a key file. It is the control.
    Own,
}

/// The files under the id of the row go only where something names the apex. A damaged version names
/// nothing. Beside a key file that does not read, a version of another name says that both are not of this
/// one, and a version of this name says that they are.
/// Breaks: a version that the clean-up can delete proves the id. A key file that does not read proves it
/// alone.
#[test]
fn a_file_that_names_no_apex_proves_no_zone() {
    let of_other = super::receipt::version_of_another_name();
    for case in [Unproven::Damaged, Unproven::OtherName, Unproven::Own] {
        let zoned = Zoned::held_plain();
        let path = zoned.disk.path(Which::Committed);
        let mut octets = std::fs::read(&path).unwrap();
        match case {
            Unproven::Damaged => {
                zoned.keys.take(CURRENT).unwrap();
                octets[40] ^= 0xff;
            }
            Unproven::OtherName => octets.clone_from(&of_other),
            Unproven::Own => {}
        }
        zoned.puts_a_version(&octets);
        let server = zoned.start();
        if case != Unproven::Damaged {
            // A key file of a later form.
            let text = String::from_utf8(zoned.keys.take(CURRENT).unwrap()).unwrap();
            let (first, rest) = text.split_once('\n').unwrap();
            assert!(first.starts_with("version"), "{first}");
            let later = format!("version = 9\n{rest}");
            zoned.keys.put(CURRENT, later.into_bytes());
        }
        let names = zoned.keys.names();
        let left = server.leave();
        assert!(matches!(left, Ok(Left::Done)), "{case:?}: {left:?}");
        serves(&server, After::Zone, "after the end");
        let (state, says) = server.ended_as("leave").unwrap();
        assert_eq!(state, AuditState::Applied, "{case:?}");
        let is_there = std::fs::read(&path).is_ok_and(|now| now == octets);
        let names_a_zone = says.unwrap() != "the signing ended";
        let is_own = case == Unproven::Own;
        assert_eq!((names_a_zone, is_there), (is_own, !is_own), "{case:?}");
        assert_eq!(zoned.keys.names(), names, "{case:?}");
    }
}

/// The directory of the keys of another zone says nothing, and it can hold the key file of the held name.
/// So the way is closed, and the reason names that directory.
/// Break: the reason is the fault alone.
#[test]
fn a_directory_that_says_nothing_is_named() {
    let zoned = Zoned::wide_with_a_held_child();
    let server = zoned.start();
    let mode = tadoru_core::node_secret::SecretFault::DirectoryWrongMode;
    zoned
        .keys
        .fail("apex", KeyFileFault::Refused(mode), usize::MAX);
    let refused = leave(&server.manager, ("child", CHILD), 50).unwrap_err();
    let says = refused.to_string();
    let path = format!("{KEYS_DIR}/{}", id());
    assert!(says.contains(&path), "{says}");
    assert_eq!(server.ended_as("child"), None);
    zoned.keys.heal();
    let left = leave(&server.manager, ("child", CHILD), 60);
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    assert_eq!(answers(&server.live, CHILD), "serves");
}

/// A save brings a zone to the held name between the read of the configuration and a look of the preview.
/// The old revision has no zone there, so its search meets a directory that says nothing. The preview looks
/// again with the new revision, where the key file of the zone answers.
/// Breaks: the revision is compared after the first search. It is compared after the second one.
#[test]
fn a_preview_searches_with_the_zone_of_the_running_revision() {
    for at_look in [1, 2] {
        let zoned = Zoned::wide_with_a_held_child();
        let server = Arc::new(zoned.start());
        let of_child = octets_of(&new_file(CHILD, 1));
        zoned
            .keys
            .1
            .put(&ZoneId::new("child-wide-test").unwrap(), &of_child);
        let mode = tadoru_core::node_secret::SecretFault::DirectoryWrongMode;
        let fault = KeyFileFault::Refused(mode);
        let (saves, keys) = (Arc::clone(&server), zoned.keys.clone());
        let mut look = 0;
        LOOKS.set(Some(Box::new(move || {
            look += 1;
            if look < at_look {
                return true;
            }
            let zone = Payload::Batch(vec![
                create(
                    "zones/child-wide-test/zone.toml",
                    &PLAIN.replace(APEX, CHILD),
                ),
                create(
                    "zones/child-wide-test/records.zone",
                    &records_at(CHILD, 9, 9),
                ),
            ]);
            saves.save("child-zone", zone).unwrap();
            keys.fail("apex", fault, usize::MAX);
            false
        })));
        let shown = offered(&server.manager, CHILD);
        LOOKS.set(None);
        let (_, lines) = shown.unwrap_or_else(|error| panic!("look {at_look}: {error}"));
        let shows = format!("The key file at {KEYS_DIR}/child-wide-test/keys.toml reads.");
        assert!(
            lines.iter().any(|line| line.starts_with(&shows)),
            "look {at_look}: {lines:?}"
        );
    }
}

/// The end of a hold waits for its publication, and its record is over, because it has no old files. A
/// replay for another change then ends each override that has no end. The one that waits keeps its record,
/// so its own try publishes the name.
/// Break: that sweep takes each override.
#[test]
fn the_sweep_of_a_replay_leaves_a_hold_on_its_way() {
    let zoned = Zoned::wide_with_a_held_child();
    let server = zoned.start();
    stop_proofs(&zoned.disk, None);
    let left = leave(&server.manager, ("child", CHILD), 50);
    assert!(matches!(left, Ok(Left::NotSettled)), "{left:?}");
    let_proofs(&zoned.disk);
    server
        .manager
        .locked_for_tests(|locked| locked.settle_overrides(at(60)));
    let received = Some((AuditState::Received, None));
    assert_eq!(server.ended_as("child"), received);
    is_held_back(&server, CHILD, "while it waits");
    super::super::super::starts::pass(&server, 90);
    assert_eq!(answers(&server.live, CHILD), "serves");
    let (state, _) = server.ended_as("child").unwrap();
    assert_eq!(state, AuditState::Applied);
}

/// A name inside a wider zone, whose own zone is gone. The wider zone answers for it only once its hold
/// ended, and not while the end waits. Another name that ends its hold in the same time has its own end.
/// Breaks: the names held back come from the holds of the store alone. One name on its way out bars or ends
/// another one.
#[test]
fn a_wider_zone_answers_only_after_the_end() {
    let zoned = Zoned::wide_with_a_held_child();
    hold(&zoned.disk.dir, APEX);
    let server = zoned.start();
    is_held_back(&server, CHILD, "at first");
    stop_proofs(&zoned.disk, None);
    for (command, apex) in [("child", CHILD), ("leave", APEX)] {
        let left = leave(&server.manager, (command, apex), 50);
        assert!(matches!(left, Ok(Left::NotSettled)), "{apex}: {left:?}");
        is_held_back(&server, apex, "while it waits");
        assert!(
            facts(&zoned.disk)
                .holds
                .iter()
                .all(|hold| hold.apex != wire(apex))
        );
    }
    assert_eq!(answers(&server.live, "wide.test"), "serves");
    let_proofs(&zoned.disk);
    super::super::super::starts::pass(&server, 90);
    assert_eq!(answers(&server.live, CHILD), "serves");
    serves(&server, After::Zone, "beside it");
    for command in ["child", "leave"] {
        let (state, _) = server.ended_as(command).unwrap();
        assert_eq!(state, AuditState::Applied, "{command}");
    }
}

/// A zone that is turned off at the held name answers nothing, so the wider zone answers after the end. The
/// person hears that first. For a zone that is on, nobody hears it.
/// Break: each zone at the name counts as one that answers.
#[test]
fn a_wider_zone_answers_over_a_zone_that_is_off() {
    for is_on in [false, true] {
        let zoned = Zoned::wide_with_a_held_child();
        let server = zoned.start();
        let meta = PLAIN.replace(APEX, CHILD);
        let meta = meta.replace("kind =", &format!("enabled = {is_on}\nkind ="));
        let zone = Payload::Batch(vec![
            create("zones/child-wide-test/zone.toml", &meta),
            create(
                "zones/child-wide-test/records.zone",
                &records_at(CHILD, 9, 9),
            ),
        ]);
        server.save("child-zone", zone).unwrap();
        is_held_back(&server, CHILD, "before the end");
        let shown = server.manager.zones().signing();
        let shown = shown.preview_override("a-1", &name(CHILD)).unwrap();
        let mut ways = shown.ways.into_iter();
        let way = ways.find(|(way, _)| *way == OverrideWay::Leave).unwrap().1;
        let OfferedWay::Open { words, .. } = way else {
            panic!("{is_on}: {way:?}");
        };
        let says = words.contains("that zone answers for it from then on");
        assert_eq!(says, !is_on, "{words}");
        let left = leave(&server.manager, ("child", CHILD), 50);
        assert!(matches!(left, Ok(Left::Done)), "{left:?}");
        assert_eq!(answers(&server.live, CHILD), "serves", "{is_on}");
        let zones = server.live.snapshot().zones.clone();
        let answering = zones
            .covering_query(&name(CHILD))
            .unwrap()
            .apex()
            .to_string();
        assert_eq!(answering == format!("{CHILD}."), is_on, "{answering}");
    }
}

/// With the server stopped the hold ends too, and the next start serves the zone, takes the old files away
/// and gives the audit row its end.
/// Break: the end asks for a running server.
#[test]
fn a_hold_ends_with_the_server_stopped() {
    let zoned = Zoned::held_plain();
    let keys = zoned.keys.clone();
    let manager = ConfigManager::open(&roots_of(&zoned.disk.dir)).unwrap();
    let manager = crate::command::with_key_files(manager, move || Ok(Box::new(keys.clone())));
    let left = leave(&manager, ("leave", APEX), 50);
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    assert_eq!(zoned.keys.names(), [CURRENT]);
    assert!(facts(&zoned.disk).holds.is_empty());
    drop(manager);
    for start in ["first", "second"] {
        let server = zoned.start();
        zoned.ended(&server, After::Zone, start);
    }
}

/// What closes the way: a signed zone, two key files of the name, and a key file that does not read now.
/// Nothing is written.
/// Break: each is left out.
#[test]
fn a_way_that_is_not_sure_writes_nothing() {
    let zoned = Zoned::new();
    hold(&zoned.disk.dir, APEX);
    let server = zoned.start();
    let left = server.leave();
    assert!(matches!(left, Err(OverrideError::Refused(_))), "{left:?}");
    assert_eq!(server.ended_as("leave"), None);
    drop(server);

    let zoned = Zoned::held_plain();
    let server = zoned.start();
    zoned.keys.fail("apex", STEP, usize::MAX);
    let left = server.leave();
    assert!(matches!(left, Err(OverrideError::Unknown(_))), "{left:?}");
    assert_eq!(server.ended_as("leave"), None);
    zoned.keys.heal();
    is_held_back(&server, APEX, "after the refusals");
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
}

/// A secondary that stands at the name, with the copy that the start read. The clients have that copy once
/// the hold ends, with no transfer and no restart.
/// Break: the zone comes from its files, and a secondary has none.
#[test]
fn a_secondary_serves_its_copy_after_the_hold() {
    let (_, payload, after) = ways().pop().unwrap();
    let zoned = Zoned::held_after(payload, after, "node");
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial=9000000\n;from=192.0.2.53:53\n\
         ;transferred=2026-10-07T10:00:00Z\n;expires=2028-10-07T10:00:00Z\n\
         {APEX}. 300 IN SOA ns.{APEX}. admin.{APEX}. 9000000 3600 600 604800 300\n\
         {APEX}. 300 IN NS ns.{APEX}.\nns.{APEX}. 300 IN A 192.0.2.5\n"
    );
    let path = zone_store::secondary_copies::path(&state_root(&zoned.disk.dir), &id());
    std::fs::write(path, text).unwrap();
    let server = zoned.start();
    is_held_back(&server, APEX, "at first");
    let left = server.leave();
    assert!(matches!(left, Ok(Left::Done)), "{left:?}");
    assert_eq!(plain_serial(&server), Ok(9_000_000));
    drop(server);
    assert_eq!(plain_serial(&zoned.start()), Ok(9_000_000));
}
