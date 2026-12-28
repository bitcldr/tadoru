//! What an open change of keys owes and what it asks of others: over a rollback, in a hold, beside
//! other zones, and over a start that has a fault of its own.

use super::doubts::{is_held, new_pair};
use super::*;
use crate::command::Renewed;
use crate::command::applying::Purpose;
use crate::command::journal::updates::Head;
use crate::command::signing::renew::hooks::BEFORE_SETTLE;
use crate::command::signing::start::hooks::{READ_ROOM, UNREAD};
use crate::command::signing::unsettled::{MOST_ROWS, Open};
use crate::command::signing::walk::tests::UNREAD as UNREAD_DECISION;
use crate::command::{RenewalDue, SeenVersions};

/// The first word of the stop of a zone whose signed files could not serve.
const STOPPED: &str = "signing-files:";

/// A change of the settings of `lab.test`, with `note` in it.
fn lab(note: &str) -> Payload {
    replace("zones/lab-test/zone.toml", &format!("{LAB}# {note}\n"))
}

/// The open work of `example.test`.
fn open_work(server: &Server) -> Option<Open> {
    let applying = server.manager.hold_for(Purpose::Ledger).unwrap();
    applying.locked().unsettled().of(&id())
}

/// The serial of the version that the row of the change `name` promises.
fn serial_of(server: &Server, name: &str) -> Option<u32> {
    KeysRow::of(&server.row(name)).unwrap().serial
}

fn is_moved(renewed: &Renewed) -> bool {
    matches!(renewed, Renewed::Moved { .. })
}

/// While the keys of `example.test` do not go on, a rollback that changes the other zone alone works.
/// One that changes a file of the zone waits, with no row in the ledger.
/// Break: a rollback counts as a change of each zone.
#[test]
fn a_rollback_waits_only_for_a_zone_that_it_changes() {
    let zone = Zoned::new();
    let server = zone.start();
    let first = server.live.revision();
    server.edit("edit", 2, 9).unwrap();
    let edited = server.live.revision();
    server.save("lab", lab("a note")).unwrap();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    let back = |to| Payload::Rollback { to };
    let refused = server.save("first", back(first));
    assert!(
        matches!(refused, Err(CommandError::NotSettled { .. })),
        "{refused:?}"
    );
    assert!(!server.has_row("first"));
    let serial = server.serves();
    let applied = server.save("lab-back", back(edited)).unwrap();
    assert_eq!(server.live.revision(), applied.revision);
    assert_eq!(server.serves(), serial);
    zone.keys.heal();
    server.settle();
    assert_eq!(server.serves().ok(), server.change("k").unwrap().serial);
    server.save("first", back(first)).unwrap();
}

/// A key file of another algorithm, or with split keys, is refused in a hold and with none. No row, no
/// prepared file and no other key file is left.
/// Breaks: a hold compares nothing. The number of the keys is not compared.
#[test]
fn a_key_file_must_fit_the_policy_also_in_a_hold() {
    let made = |algorithm: NewKeyAlgorithm, mode, roles: &[KeyRole], revision| {
        let key = |role: &KeyRole| StoredKey::generate(algorithm, *role, RolloverState::Active);
        let keys = roles.iter().map(|role| key(role).unwrap()).collect();
        let apex = Name::from_text(APEX).unwrap();
        KeyFile::new(revision, &apex, algorithm.into(), mode, keys).unwrap()
    };
    let other = |revision| {
        made(
            NewKeyAlgorithm::Ed25519,
            KeyMode::Csk,
            &[KeyRole::Csk],
            revision,
        )
    };
    let split = |revision| {
        let roles = [KeyRole::Ksk, KeyRole::Zsk];
        made(
            NewKeyAlgorithm::EcdsaP256Sha256,
            KeyMode::KskZsk,
            &roles,
            revision,
        )
    };
    for holds in [true, false] {
        let zone = Zoned::new();
        let old = zone.keys.octets(CURRENT);
        let mut server = zone.start();
        if holds {
            drop(server);
            hold(&zone.disk.dir, APEX);
            server = zone.start();
        }
        let files: [(&dyn Fn(u64) -> KeyFile, &str); 2] =
            [(&other, "algorithm"), (&split, "split_keys")];
        for (file, word) in files {
            let done = server.change_by("k", ("a new key", None), &mut |base| {
                Ok(file(base.revision))
            });
            let refused = done.unwrap_err().to_string();
            assert!(refused.contains(word), "{holds}: {refused}");
            assert!(!server.has_row("k"), "{holds}, {word}");
            assert!(zone.keys.octets(CURRENT) == old, "{holds}, {word}");
            zone.is_clean(word);
        }
    }
}

/// The pointer does not sync once the clients have the version. The change is made then: the version
/// takes no room twice, the command has its end, and the next try names the file.
/// Break: the sync comes before the change is at its result.
#[test]
fn a_pointer_that_does_not_sync_after_the_publication_owes_the_rename_alone() {
    let zone = Zoned::new();
    let server = zone.start();
    let publishes = Box::new(|| fail_pointer_sync_for_tests(true));
    *server.hands.publishes.lock().unwrap() = Some(publishes);
    let done = server.change_by("k", ("a pair", None), &mut |base| {
        Ok(new_pair(base.revision))
    });
    fail_pointer_sync_for_tests(false);
    assert_eq!(server.serves().ok(), done.unwrap().serial);
    assert_eq!(server.state("k"), CommandState::Activated);
    assert_eq!(server.live.record_reserve().pending(), 0);
    assert_eq!(zone.disk.files(), (true, true));
    assert!(matches!(open_work(&server), Some(Open::Rename(_))));
    assert!(server.settle().is_empty());
    zone.is_clean("named");
}

fn signing(server: &Server) -> crate::command::handles::SigningHandle<'_> {
    server.manager.zones().signing()
}

/// The file of the version is lost after its row, and the ledger works. The change is made, and the
/// next try names the zone until it has a new version, whoever asked before. A look says that it is due.
/// Breaks: only an entry that waits for the ledger names the zone. The task of the renewals hears nothing.
#[test]
fn a_loss_after_the_row_is_told_also_where_nothing_else_is_owed() {
    let zone = Zoned::new();
    let server = zone.start();
    let next = zone.disk.path(Which::Next);
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&next).unwrap();
            None
        }));
    });
    let done = server.change("k").unwrap();
    assert_eq!(server.serves().ok(), done.serial);
    assert!(open_work(&server).is_none());
    server.save("lab", lab("a note")).unwrap();
    let due = || {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(T0 + 60);
        let found = signing(&server).renewals(&mut SeenVersions::default(), now);
        assert_eq!(found[0].zone, id());
        found[0].due
    };
    for _ in 0..2 {
        assert_eq!(server.settle(), [id()]);
        assert_eq!(due(), RenewalDue::Now);
    }
    assert!(is_moved(&server.renew(T0 + 60)));
    assert!(server.settle().is_empty());
    assert!(matches!(due(), RenewalDue::At(_)));
    zone.is_clean("renewed");
}

/// Eight held zones, each with an open change of keys, hold no version. So another zone gets its
/// signatures. One more change is refused, and leaves no row.
/// Breaks: each open change counts as a version. The changes have no limit.
#[test]
fn open_changes_with_no_version_take_no_place_of_one() {
    let held = Zoned::new();
    drop(held.start());
    hold(&held.disk.dir, APEX);
    let server = held.start();
    held.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    let open = open_work(&server);
    assert!(matches!(open, Some(Open::Keys(_))));

    let zone = Zoned::new();
    let server = zone.start();
    let put = |open: Option<&Open>| {
        let applying = server.manager.hold_for(Purpose::Ledger).unwrap();
        for at in 0..MOST_ROWS {
            let other = ZoneId::new(&format!("held-{at}")).unwrap();
            applying.locked().unsettled().put(&other, open.cloned());
        }
    };
    put(open.as_ref());
    assert!(is_moved(&server.renew(T0 + 12 * DAY)));
    let refused = server.change("ninth").unwrap_err().to_string();
    assert!(refused.contains("too many changes of keys"), "{refused}");
    assert!(!server.has_row("ninth"));
    put(None);
    server.change("ninth").unwrap();
}

/// What is wrong at a start that finds a decided change of keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtStart {
    /// The start has no room for the signed version.
    NoRoom,
    /// The prepared version does not read once its row moved.
    Unread,
    /// The same, and it is gone at the next try.
    UnreadThenLost,
    /// The file goes right after the row moved.
    Lost,
    /// The same, and the delete of the decision lands with an error.
    LostAndForgotten,
    /// The first read of the decision fails.
    NoDecision,
    /// The same, and the version is gone at the next try, so the change fails.
    NoDecisionThenLost,
    /// The first read of the decision works, and each later one of the start fails.
    NoSecondLook,
}

/// A start ends a change of keys, or cannot, and the version of the row does not serve. No restart is
/// needed: the next try gives the clients the version that the row names, or names the zone for a
/// renewal. The stop of the start is gone then, also for each later save.
/// Breaks: the start forgets the duty at the end of the change. A stopped zone counts as one with
/// other records. The stop stays in the book. A lost version leaves the zone stopped. A decision that
/// did not read is asked by no later try. The entry does not keep that the row moved.
#[test]
fn a_start_with_a_fault_leaves_no_zone_behind() {
    use AtStart::*;
    for fault in [
        NoRoom,
        Unread,
        UnreadThenLost,
        Lost,
        LostAndForgotten,
        NoDecision,
        NoDecisionThenLost,
        NoSecondLook,
    ] {
        let case = format!("{fault:?}");
        let zone = Zoned::new();
        let server = zone.start();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_open(&server.change("k")));
        drop(server);
        zone.keys.heal();
        let next = zone.disk.path(Which::Next);
        match fault {
            NoRoom => READ_ROOM.set(Some(1)),
            Unread | UnreadThenLost => UNREAD.set(Some(Which::Next)),
            Lost | LostAndForgotten => {
                let next = next.clone();
                zone.keys.before("discard", move || {
                    std::fs::remove_file(next).unwrap();
                    if fault == LostAndForgotten {
                        let starting = STARTING.with(|manager| manager.borrow().upgrade()).unwrap();
                        on_store_of(
                            &starting,
                            state::SerialWitness::fail_next_write_after_commit,
                        );
                    }
                });
            }
            NoDecision | NoDecisionThenLost => UNREAD_DECISION.set(Some((0, 1))),
            NoSecondLook => UNREAD_DECISION.set(Some((1, usize::MAX))),
        }
        let mut server = zone.start();
        let is_noted = matches!(open_work(&server), Some(Open::Keys(_)));
        let is_read = matches!(fault, NoDecision | NoDecisionThenLost);
        assert_eq!(is_noted, !is_read, "{case}");
        READ_ROOM.set(None);
        UNREAD.set(None);
        assert_eq!(
            UNREAD_DECISION.take().is_some(),
            fault == NoSecondLook,
            "{case}"
        );
        if fault == LostAndForgotten {
            assert!(!zone.disk.is_open(), "the store forgot the decision");
        }
        let ends = !matches!(fault, NoDecision | NoDecisionThenLost | NoSecondLook);
        let state = match ends {
            true => CommandState::Activated,
            false => CommandState::Received,
        };
        assert_eq!(server.state("k"), state, "{case}");
        let stop = server.zone().explicit_stop().map(String::from);
        match fault {
            NoSecondLook => assert_eq!(server.serves(), Ok(zone.serial), "{case}"),
            Lost | LostAndForgotten => assert!(
                server.serves().is_err() && stop.is_none(),
                "{case}: {stop:?}"
            ),
            _ => assert!(stop.unwrap().starts_with(STOPPED), "{case}"),
        }

        let loses = matches!(fault, UnreadThenLost | NoDecisionThenLost);
        if loses {
            std::fs::remove_file(&next).unwrap();
        }
        let is_lost = matches!(fault, UnreadThenLost | Lost | LostAndForgotten);
        // The task of the renewals tries the rest of the change again on its own.
        assert!(signing(&server).is_open() || is_lost, "{case}");
        signing(&server).settle_open(at(60));
        let named = server.settle();
        assert_eq!(named, if is_lost { vec![id()] } else { vec![] }, "{case}");
        assert_eq!(server.zone().explicit_stop(), None, "{case}");
        match fault {
            UnreadThenLost | Lost | LostAndForgotten => {
                assert!(server.serves().is_err(), "{case}");
                assert!(is_moved(&server.renew(T0 + 60)), "{case}");
            }
            NoDecisionThenLost => {
                assert_eq!(server.serves(), Ok(zone.serial), "{case}");
                assert_eq!(server.state("k"), CommandState::Failed, "{case}");
            }
            _ => assert_eq!(
                server.serves().ok(),
                server.change("k").unwrap().serial,
                "{case}"
            ),
        }
        zone.is_clean(&case);
        assert!(open_work(&server).is_none(), "{case}");
        assert_eq!(zone.served_key(), zone.keys.identity(CURRENT), "{case}");
        let serial = server.serves().unwrap();
        for turn in ["one", "two"] {
            server.save(turn, lab(turn)).unwrap();
            assert_eq!(server.serves(), Ok(serial), "{case}");
            drop(server);
            server = zone.start();
            assert_eq!(server.serves(), Ok(serial), "{case}");
        }
    }
}

/// A walk that goes on after a start asks for room before it moves the key file. A version whose row
/// moved, and that has no room, stops its zone with that reason, and the command has its end. Both
/// serve once there is room, with no restart.
/// Breaks: the walk asks nothing. No room after the row leaves the command open. The zone serves the
/// version of before on.
#[test]
fn a_change_with_no_room_waits_before_its_row_and_stops_after_it() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("retire", STEP, usize::MAX);
    let pair = ("a pair", None);
    let done = server.change_by("k", pair, &mut |base| Ok(new_pair(base.revision)));
    assert!(is_open(&done), "{done:?}");
    drop(server);
    let server = zone.start();
    zone.keys.heal();
    let reserve = server.live.record_reserve();
    let retires = zone.keys.count("retire");
    let left = |more: usize| zone::MAX_SET_RECORDS - server.spent() - more;
    reserve.set(left(0));
    assert!(server.settle().is_empty());
    assert_eq!(zone.keys.count("retire"), retires);
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    assert_eq!(server.serves(), Ok(zone.serial));
    assert_eq!(reserve.pending(), 0);
    reserve.set(0);
    assert!(server.settle().is_empty());
    assert_eq!(server.serves().ok(), serial_of(&server, "k"));
    assert_eq!(reserve.pending(), 0);
    zone.is_clean("before the row");

    let live = Arc::clone(&server.live);
    zone.keys.before("commit", move || {
        live.record_reserve().set(zone::MAX_SET_RECORDS - 1);
    });
    let done = server.change("k2").unwrap();
    assert_eq!(server.state("k2"), CommandState::Activated);
    let stop = server.zone().explicit_stop().map(String::from).unwrap();
    assert!(
        stop.starts_with(STOPPED) && stop.contains("no room"),
        "{stop}"
    );
    assert!(server.settle().is_empty());
    assert!(server.serves().is_err());
    assert_eq!(reserve.pending(), 0);
    reserve.set(0);
    assert!(server.settle().is_empty());
    assert_eq!(server.serves().ok(), done.serial);
    zone.is_clean("after the row");
    server.save("lab", lab("a note")).unwrap();
    assert_eq!(server.serves().ok(), done.serial);
}

/// A stop for the room and its end leave the place of the zone in its journal as it was. One that was
/// not settled before the stop stays so, because it can stand for an append that failed.
/// Breaks: the stop leaves its own place. A place that was not settled counts as settled.
#[test]
fn a_zone_that_runs_again_has_its_old_place_in_the_journal() {
    let place = |sequence| state::JournalPlace {
        journal: [7; 16],
        sequence,
    };
    for is_settled in [true, false] {
        let zone = Zoned::new();
        let server = zone.start();
        let before = match is_settled {
            true => Head::At {
                place: place(3),
                history: [8; 32],
                revision: server.live.revision().value(),
                header_base: 1,
            },
            false => Head::Unsettled { known: place(3) },
        };
        let locked = |call: &dyn Fn(crate::command::Locked<'_>)| {
            call(server.manager.hold_for(Purpose::Ledger).unwrap().locked());
        };
        locked(&|locked| locked.set_head(&id(), before));
        let live = Arc::clone(&server.live);
        zone.keys.before("commit", move || {
            live.record_reserve().set(zone::MAX_SET_RECORDS - 1);
        });
        let done = server.change("k").unwrap();
        assert!(server.serves().is_err());
        assert!(server.settle().is_empty());
        server.live.record_reserve().set(0);
        assert!(server.settle().is_empty());
        assert_eq!(server.serves().ok(), done.serial);
        locked(&|locked| assert_eq!(locked.head(&id()), Some(before)));
    }
}

/// A start stops the zone because its version did not read, or because nothing says yet whether its row
/// moved. Then the version has no room. The set and the book of the zones name the room, which is what
/// a person can change.
/// Breaks: the reason of the start stays, after the row and before it.
#[test]
fn a_stopped_zone_says_the_cause_that_holds_it_now() {
    for has_moved in [true, false] {
        let zone = Zoned::new();
        let server = zone.start();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_open(&server.change("k")));
        drop(server);
        zone.keys.heal();
        match has_moved {
            true => UNREAD.set(Some(Which::Next)),
            false => UNREAD_DECISION.set(Some((0, 1))),
        }
        let server = zone.start();
        UNREAD.set(None);
        let stop = || server.zone().explicit_stop().map(String::from);
        let first = stop().unwrap();
        let says_room = |stop: &str| stop.starts_with(STOPPED) && stop.contains("no room");
        assert!(first.starts_with(STOPPED) && !says_room(&first), "{first}");
        server
            .live
            .record_reserve()
            .set(zone::MAX_SET_RECORDS - server.spent());
        for _ in 0..2 {
            assert!(server.settle().is_empty());
            let now = stop().unwrap();
            assert!(says_room(&now), "{has_moved}: {now}");
            let applying = server.manager.hold_for(Purpose::Ledger).unwrap();
            let book = applying.locked().zone_book().stop_reason(&id());
            assert_eq!(book.as_deref(), Some(&*now));
        }
        server.live.record_reserve().set(0);
        assert!(server.settle().is_empty());
        assert_eq!(server.serves().ok(), server.change("k").unwrap().serial);
        assert_eq!(stop(), None);
    }
}

/// A renewal in the place of a lost version ends with an error after its row landed. The next try
/// serves it, and names no zone: the loss is over.
/// Break: only a renewal with no error ends the request for one.
#[test]
fn a_renewal_that_a_later_try_ends_makes_the_lost_version_good() {
    let zone = Zoned::new();
    let server = zone.start();
    let next = zone.disk.path(Which::Next);
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&next).unwrap();
            None
        }));
    });
    let lost = server.change("k").unwrap();
    server.store(state::SerialWitness::fail_next_write_after_commit);
    let renewed = server.renew(T0 + 60);
    assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
    assert_eq!(server.serves().ok(), lost.serial);
    assert!(server.settle().is_empty());
    assert!(server.serves().ok() > lost.serial);
    assert!(server.settle().is_empty());
    zone.is_clean("served");
}

/// A delete of the prepared key file that did not sync keeps the row open, before the decision and
/// after it, and so does the next try. The row fails only after a sync.
/// Breaks: a name with no file is not synced again. The ledger says the end before the files go. The first
/// call gives the error of the decision.
#[test]
fn a_change_fails_only_after_its_prepared_file_went_for_certain() {
    for is_decided in [false, true] {
        let case = format!("{is_decided}");
        let zone = Zoned::new();
        let server = zone.start();
        zone.keys.fail("sync of discard", STEP, 2);
        match is_decided {
            false => {
                server.store(state::SerialWitness::fail_next_write);
                assert!(is_open(&server.change("k")), "{case}");
            }
            true => {
                zone.keys.fail("commit", STEP, 2);
                assert!(is_open(&server.change("k")), "{case}");
                std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
                server.settle();
            }
        }
        assert!(zone.keys.octets(NEXT).is_none(), "{case}");
        assert_eq!(server.state("k"), CommandState::Received, "{case}");
        server.settle();
        assert_eq!(server.state("k"), CommandState::Received, "{case}");
        server.settle();
        assert_eq!(server.state("k"), CommandState::Failed, "{case}");
        assert_eq!(server.serves(), Ok(zone.serial), "{case}");
        zone.is_clean(&case);
    }
}

/// A start finds an open generation of another zone and an open change of keys, whose command comes
/// first by its name. The generation does not end at that start, so the change of keys is only noted:
/// its zone serves the version of before, and nothing of it moves. The next start ends both.
/// Breaks: the decisions go by their names alone. The bar is not asked.
#[test]
fn a_change_of_keys_waits_for_an_open_generation() {
    let zone = Zoned::new();
    let other = ZoneId::new("lab-test").unwrap();
    zone.disk.keys.put(&other, &key("lab.test").0);
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("a-key")));
    let blocks = |sql: &str| zone.disk.outside(sql);
    let apex: String = wire("lab.test")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    blocks(&format!(
        "CREATE TRIGGER no_proof BEFORE UPDATE ON witness WHEN NEW.apex = x'{apex}'
         BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END"
    ));
    server.store(state::SerialWitness::fail_next_write_after_commit);
    let policy = "name = \"lab.test\"\nkind = \"primary\"\n[signing]\nenabled = true\n";
    let saved = server.save("b-signs", replace("zones/lab-test/zone.toml", policy));
    assert!(
        matches!(saved, Err(CommandError::NotSettled { .. })),
        "{saved:?}"
    );
    drop(server);
    zone.keys.heal();
    let commits = zone.keys.count("commit");

    let server = zone.start();
    assert_eq!(held(&server).len(), 1);
    assert_eq!(zone.keys.count("commit"), commits);
    assert_eq!(server.state("a-key"), CommandState::Received);
    assert_eq!(server.serves(), Ok(zone.serial));
    assert!(is_open(&server.change("a-key")));
    assert!(server.settle().is_empty());
    assert_eq!(zone.keys.count("commit"), commits);
    drop(server);
    let_proofs(&zone.disk);
    let server = zone.start();
    assert!(held(&server).is_empty());
    assert_eq!(server.state("b-signs"), CommandState::Activated);
    let done = server.change("a-key").unwrap();
    assert_eq!(server.serves().ok(), done.serial);
    assert!(!is_held(&server));
    zone.is_clean("both");
}
