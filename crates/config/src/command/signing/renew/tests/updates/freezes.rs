//! A freeze of a zone that is signed or held: what it leaves as it was, and each way that its write
//! ends.

use tadoru_core::rights::Authority;

use super::super::open::left_open;
use super::*;
use crate::command::signing::guard::tests::hold;
use crate::command::zone_files::freeze::BETWEEN_LOCKS;
use crate::command::{Freeze, Thaw, ThawSerial};

type Frozen = Result<Freeze, CommandError>;

impl Updated {
    fn freeze(&self, name: &str) -> Frozen {
        freeze(&self.run.manager, name)
    }

    fn thaw(&self, name: &str) {
        let by = (
            crate::command::tests::by_hand(),
            Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let (name, at) = (CommandId::new(name).unwrap(), UnixSeconds::new(NOW + 95));
        let zones = self.run.manager.zones();
        let made = zones.thaw(&id(), name, by, at, ThawSerial::AsWritten);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
    }

    fn is_frozen(&self) -> bool {
        let is_held = self.run.manager.files_held(&id()).waits();
        assert_eq!(self.run.zone().frozen().is_some(), is_held);
        is_held
    }

    fn settle(&self) {
        let signing = self.run.manager.zones().signing();
        signing.settle_open(UnixSeconds::new(NOW + 90));
    }

    fn has_row(&self, name: &str) -> bool {
        let name = CommandId::new(name).unwrap();
        self.run.manager.control.get(&name).unwrap().is_some()
    }
}

/// Freeze the zone, with `name` as the key of the request.
fn freeze(manager: &ConfigManager, name: &str) -> Frozen {
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let (name, at) = (CommandId::new(name).unwrap(), UnixSeconds::new(NOW + 75));
    manager.zones().freeze_keyed(&id(), name, by, at)
}

fn is_made(frozen: &Frozen) -> bool {
    matches!(frozen, Ok(Freeze::Made(_)))
}

/// `records.zone` in the configuration root, as an operator reads it.
fn text(fixture: &Fixture) -> String {
    let config = fixture.dir.path().join("config");
    std::fs::read_to_string(config.join("zones/example-test/records.zone")).unwrap()
}

/// A freeze writes the updates into the file with the serial of the records, and nothing of the
/// signer. The version, its file and its row stay, also with no key. After a restart, the zone is
/// frozen. A thaw ends that, and the zone takes updates and a second freeze.
/// Breaks: the freeze has the serial that serves. The checkpoint signs the zone. The file has the
/// records of the signer.
#[test]
fn a_freeze_keeps_the_version_of_a_signed_zone() {
    for updates in [0, 1, 3] {
        let (fixture, keys, serial) = signed();
        let mut server = Updated::of(&fixture, &keys);
        for step in 0..updates {
            let done = server.send(&format!("b{step}"), 9);
            assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        }
        drop(server);
        server = Updated::of(&fixture, &[]);
        let source = server.run.zone().soa().serial;
        let (octets, row) = (fixture.octets(), fixture.row());
        let frozen = server.freeze("f1");
        let Ok(Freeze::Made(at)) = &frozen else {
            panic!("{updates}: {frozen:?}");
        };
        assert_eq!(at.serial, source, "{updates}");
        let text = text(&fixture);
        assert!(text.contains(&source.value().to_string()), "{text}");
        for step in 0..updates {
            assert!(text.contains(&format!("b{step}")), "{text}");
        }
        for signer in ["RRSIG", "DNSKEY", "NSEC"] {
            assert!(!text.contains(signer), "{signer}: {text}");
        }
        for restarts in [false, true] {
            if restarts {
                drop(server);
                server = Updated::of(&fixture, &keys);
            }
            assert!(server.is_frozen(), "{updates}, {restarts}");
            assert_eq!(server.run.serves(), Ok(serial + updates), "{updates}");
            assert_eq!(server.run.zone().soa().serial, source, "{updates}");
            assert!(fixture.octets() == octets, "{updates}, {restarts}");
            assert_eq!(fixture.row().serial, row.serial, "{updates}, {restarts}");
            assert_eq!(fixture.row().digest, row.digest, "{updates}, {restarts}");
            assert_eq!(server.state("f1"), CommandState::Activated, "{updates}");
            let done = server.send(&format!("n{restarts}"), 9);
            assert!(
                matches!(done, Err(UpdateFailed::Frozen { .. })),
                "{updates}: {done:?}"
            );
        }
        let again = server.freeze("f2");
        assert!(matches!(again, Ok(Freeze::Already(_))), "{again:?}");
        let renewed = server.run.renew(T0 + 20 * DAY);
        assert_eq!(moved(&renewed), serial + updates + 1);
        assert!(server.is_frozen());
        server.thaw("t1");
        assert!(!server.is_frozen());
        let done = server.send("e", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        let frozen = server.freeze("f3");
        assert!(is_made(&frozen), "{frozen:?}");
        assert_eq!(server.run.serves(), Ok(serial + updates + 2), "{updates}");
    }
}

/// A held zone answers nothing, and a freeze gives its records with each update to the operator. The
/// hold and the row stay.
/// Break: the checkpoint of a held zone is refused.
#[test]
fn a_held_zone_can_be_frozen() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    let done = server.send("b", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    let source = server.run.zone().soa().serial;
    drop(server);
    hold(&fixture.dir, APEX);
    let server = Updated::of(&fixture, &keys);
    let (says, row) = (server.run.serves(), fixture.row());
    assert!(says.is_err());
    let frozen = server.freeze("f");
    assert!(is_made(&frozen), "{frozen:?}");
    let text = text(&fixture);
    assert!(text.contains('b') && text.contains(&source.value().to_string()));
    assert_eq!(server.run.serves(), says);
    assert_eq!(fixture.row(), row);
    drop(server);
    let server = Updated::of(&fixture, &keys);
    assert_eq!(server.run.serves(), says);
    assert!(server.run.manager.files_held(&id()).waits());
    server.thaw("t");
}

/// A freeze whose write failed is taken back. Where that works at once, the zone is as before, and
/// the same key gives the same refusal. Else the zone is unsettled until a later turn takes the
/// freeze back: no update, no second freeze, no renewal and no save goes on. A start asks the
/// journal in place of that turn.
/// Breaks: a failed write is not taken back. A take-back that failed counts as done. A save, a
/// renewal, an update or a freeze goes on beside the freeze. The write cuts the file by itself. The
/// zone is not named as unsettled.
#[test]
fn a_freeze_whose_write_failed_is_taken_back() {
    let note = |name| crate::command::tests::command(name, replace("server.toml", "# a note\n"));
    for (case, is_there) in [("write", false), ("torn", false), ("sync", true)] {
        for ends in ["at once", "timer", "save", "freeze", "start"] {
            let says = (case, ends);
            let (fixture, keys, serial) = signed();
            let server = Updated::of(&fixture, &keys);
            let earlier = frames(&fixture);
            match case {
                "write" => FAIL_NEXT_APPEND.set(true),
                "torn" => {
                    TEAR_NEXT_APPEND.set(true);
                    KEEP_NEXT_TAIL.set(true);
                }
                _ => FAIL_NEXT_SYNC.set(true),
            }
            let fail = || RETRACT_FAILS_AT.set((ends != "at once").then_some(0));
            fail();
            let frozen = server.freeze("f1");
            KEEP_NEXT_TAIL.set(false);
            let refused = frozen.unwrap_err().to_string();
            assert!(!server.is_frozen(), "{says:?}");
            assert_eq!(server.run.serves(), Ok(serial), "{says:?}");
            if ends != "at once" {
                assert!(refused.contains("again each minute"), "{refused}");
                let reason = server.is_unsettled().unwrap();
                assert!(reason.contains("freeze"), "{says:?}: {reason}");
                assert_eq!(server.state("f1"), CommandState::Received, "{says:?}");
                fail();
                let done = server.send("c", 9);
                assert!(done.is_err(), "{says:?}: {done:?}");
                fail();
                let second = server.freeze("f2");
                assert!(second.is_err(), "{says:?}: {second:?}");
                assert!(!server.has_row("f2"), "{says:?}");
                fail();
                let renewed = server.run.renew(T0 + 20 * DAY);
                assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
                fail();
                let saved = (server.run.manager).submit(note("n1"), UnixSeconds::new(NOW + 80));
                assert!(saved.is_err(), "{says:?}: {saved:?}");
                RETRACT_FAILS_AT.set(None);
            }
            match ends {
                "timer" => server.settle(),
                "save" => {
                    let saved = (server.run.manager).submit(note("n2"), UnixSeconds::new(NOW + 81));
                    assert!(saved.is_ok(), "{says:?}: {saved:?}");
                }
                "freeze" => {
                    let second = server.freeze("f2");
                    assert!(is_made(&second), "{says:?}: {second:?}");
                    server.thaw("t2");
                }
                _ => {}
            }
            if ends != "start" {
                assert_eq!(server.state("f1"), CommandState::Failed, "{says:?}");
                assert_eq!(server.is_unsettled(), None, "{says:?}");
                assert!(!server.is_frozen(), "{says:?}");
                let more = if ends == "freeze" { 2 } else { 0 };
                assert_eq!(frames(&fixture), earlier + more, "{says:?}");
                let done = server.send("e", 9);
                assert!(
                    matches!(done, Ok(UpdateDone::Applied)),
                    "{says:?}: {done:?}"
                );
            }
            drop(server);

            let server = Updated::of(&fixture, &keys);
            let is_frozen = is_there && ends == "start";
            assert_eq!(server.is_frozen(), is_frozen, "{says:?}");
            let state = match is_frozen {
                true => CommandState::Activated,
                false => CommandState::Failed,
            };
            assert_eq!(server.state("f1"), state, "{says:?}");
            assert_eq!(server.is_unsettled(), None, "{says:?}");
            assert_eq!(server.has("e"), ends != "start", "{says:?}");
        }
    }
}

/// A panic after the write of the freeze leaves its frame for the next turn, which takes it back. A
/// panic in the publication leaves a zone that is frozen on the disk, and the server takes no update
/// for it. A ledger that does not take an end leaves the command for the next start.
/// Breaks: the entry comes after the write. The files of the zone are open after the publication
/// panicked.
#[test]
fn a_stop_in_a_freeze_loses_nothing() {
    for case in ["append", "publication", "failed end", "made end"] {
        let (fixture, keys, serial) = signed();
        let mut server = Updated::of(&fixture, &keys);
        let earlier = frames(&fixture);
        let panics = Arc::new(AtomicBool::new(false));
        let panics_once = Arc::clone(&panics);
        server.run.manager =
            (server.run.manager).with_zones_commit(Box::new(move |_: &Arc<Zones>| {
                assert!(!panics_once.swap(false, Ordering::SeqCst), "for a test");
            }));
        match case {
            "append" | "failed end" => STOP_AFTER.set(Some(Step::Append)),
            "publication" => panics.store(true, Ordering::SeqCst),
            _ => server.ledger(&stops("UPDATE OF state", "NEW.id = 'f'")),
        }
        let frozen = catch_unwind(AssertUnwindSafe(|| server.freeze("f")));
        assert_eq!(frozen.is_err(), case != "made end", "{case}: {frozen:?}");
        assert_eq!(frames(&fixture), earlier + 1, "{case}");
        let is_kept = matches!(case, "publication" | "made end");
        if case == "failed end" {
            server.ledger(&stops("UPDATE OF state", "TRUE"));
        }
        let owes = {
            let held = server.run.manager.hold_for(Purpose::Read).unwrap();
            held.locked().unsettled().is_uncertain(&id())
        };
        assert_eq!(owes, !is_kept, "{case}");
        server.settle();
        if case == "failed end" {
            server.ledger("DROP TRIGGER stops_b");
        }
        // The answers do not have a freeze whose publication panicked, and only a start gives it.
        let is_open = server.is_unsettled().is_some();
        assert_eq!(is_open, case == "publication", "{case}");
        assert!(
            server.run.manager.files_held(&id()).waits() == is_kept,
            "{case}"
        );
        let done = server.send("b", 9);
        assert_eq!(done.is_ok(), !is_kept, "{case}: {done:?}");
        assert_eq!(frames(&fixture), earlier + 1, "{case}");
        if case == "failed end" || case == "made end" {
            assert_eq!(server.state("f"), CommandState::Received, "{case}");
        }
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.is_frozen(), is_kept, "{case}");
        let state = match is_kept {
            true => CommandState::Activated,
            false => CommandState::Failed,
        };
        assert_eq!(server.state("f"), state, "{case}");
        assert_eq!(server.has("b"), !is_kept, "{case}");
        let more = u32::from(!is_kept);
        assert_eq!(server.run.serves(), Ok(serial + more), "{case}");
    }
}

/// A freeze waits for each earlier write of the zone that is not at its end. It writes no command
/// and no revision then, so the same key freezes the zone later.
/// Breaks: a step is not tried first. The look comes only under the second lock, or only under the
/// first. The doubt of the zone is not asked.
#[test]
fn a_freeze_waits_for_the_write_before_it() {
    for case in ["renewal", "name", "row", "append", "ledger"] {
        for is_late in [false, true] {
            let says = (case, is_late);
            let (fixture, keys, _) = signed();
            let server = Arc::new(Updated::of(&fixture, &keys));
            let revision = || server.run.manager.generations.current().unwrap();
            let before = revision();
            let leaves = {
                let (server, root) = (Arc::clone(&server), fixture.root());
                let path = fixture.path(Which::Committed);
                move || match case {
                    "renewal" => {
                        left_open(&server.run, T0 + 20 * DAY, true);
                        // The next proof of the row fails too.
                        server.run.store(state::SerialWitness::fail_next_read);
                    }
                    "name" => {
                        left_open(&server.run, T0 + 20 * DAY, true);
                        std::fs::remove_file(&path).unwrap();
                        std::fs::create_dir(&path).unwrap();
                        assert!(server.run.settle().is_empty());
                    }
                    "row" => {
                        let done = server.send_by("b", 9, &|| {
                            in_state(&root, NO_ROW);
                            Some(server.shares.one())
                        });
                        assert!(is_not_known(&done), "{done:?}");
                    }
                    "append" => {
                        FAIL_NEXT_SYNC.set(true);
                        RETRACT_FAILS_AT.set(Some(0));
                        assert!(is_not_known(&server.send("b", 9)));
                        // Each turn of the freeze tries once.
                        RETRACT_FAILS_AT.set(Some(0));
                    }
                    _ => {
                        server.ledger(&stops("UPDATE OF state", "TRUE"));
                        let done = server.send("b", 9);
                        assert!(is_not_known(&done), "{done:?}");
                    }
                }
            };
            match is_late {
                false => leaves(),
                true => BETWEEN_LOCKS.set(Some(Box::new(move |_| leaves()))),
            }
            let frozen = server.freeze("f");
            let refused = frozen.unwrap_err();
            assert!(
                !matches!(refused, CommandError::Invalid(_)),
                "{says:?}: {refused}"
            );
            assert!(!server.has_row("f"), "{says:?}");
            assert_eq!(revision(), before, "{says:?}");
            assert!(!server.is_frozen(), "{says:?}");
            match case {
                "renewal" => {}
                "name" => std::fs::remove_dir(fixture.path(Which::Committed)).unwrap(),
                "row" => state(&fixture, "DROP TRIGGER no_row"),
                "append" => RETRACT_FAILS_AT.set(None),
                _ => server.ledger("DROP TRIGGER stops_b"),
            }
            let frozen = server.freeze("f");
            assert!(is_made(&frozen), "{says:?}: {frozen:?}");
            assert!(!server.shares.is_in_doubt(), "{says:?}");
            let has = matches!(case, "row" | "ledger");
            assert_eq!(server.has("b"), has, "{says:?}");
            assert_eq!(text(&fixture).contains("\nb"), has, "{says:?}");
            assert_eq!(server.run.serves(), Ok(fixture.serial()), "{says:?}");
        }
    }
}

/// A freeze that comes while a renewal makes its signatures stays, and the renewal ends.
/// Break: a version that is made beside a freeze thaws the zone.
#[test]
fn a_freeze_in_a_renewal_stays() {
    let (fixture, keys, serial) = signed();
    let server = Arc::new(Updated::of(&fixture, &keys));
    let (own, mut is_first) = (Arc::clone(&server), true);
    crate::command::signing::run::hooks::at_each_part(move |_| {
        if std::mem::take(&mut is_first) {
            let frozen = own.freeze("f");
            assert!(is_made(&frozen), "{frozen:?}");
        }
    });
    let renewed = server.run.renew(T0 + 20 * DAY);
    crate::command::signing::run::hooks::at_each_part(|_| {});
    assert!(server.is_frozen(), "{renewed:?}");
    server.run.renew(T0 + 20 * DAY);
    assert_eq!(server.run.serves(), Ok(serial + 1), "{renewed:?}");
    assert_eq!(fixture.serial(), serial + 1);
    assert!(server.is_frozen());
}

/// With the server stopped, no freeze of a signed or a held zone is taken, and the words say what to
/// do. Nothing is written.
/// Break: the freeze is taken with no server.
#[test]
fn a_freeze_with_the_server_stopped_says_to_start_it() {
    for is_held in [false, true] {
        let (fixture, ..) = signed();
        if is_held {
            hold(&fixture.dir, APEX);
        }
        let earlier = frames(&fixture);
        let roots = crate::command::tests::roots_of(&fixture.dir);
        let manager = ConfigManager::open(&roots).unwrap();
        let refused = freeze(&manager, "f").unwrap_err().to_string();
        assert!(refused.contains("Start the server"), "{is_held}: {refused}");
        assert_eq!(frames(&fixture), earlier, "{is_held}");
    }
}
