//! The two tables of the guard through a save, with real keys and the real store.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::guard::tests::serve_signed;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks;

use super::rounds::{create, new_zone_of};
use super::turns::Hooked;
use super::*;

fn with_algorithm(days: u16, algorithm: &str) -> String {
    let own = format!("enabled = true\nalgorithm = \"{algorithm}\"\n");
    signed_for(days).replace("enabled = true\n", &own)
}

fn turned_off(meta: &str) -> String {
    meta.replacen("kind =", "enabled = false\nkind =", 1)
}

/// The records of `example.test` at `serial` with a host whose TTL is `ttl`.
fn with_ttl(serial: u32, ttl: u32) -> Payload {
    let records = records_at(APEX, serial, 9);
    replace(RECORDS, &format!("{records}long {ttl} IN A 192.0.2.7\n"))
}

fn says(refused: CommandError) -> String {
    assert!(matches!(refused, CommandError::Invalid(_)), "{refused:?}");
    refused.to_string()
}

/// A signed zone that is turned off answers nothing at once, and it takes changes with no signature.
/// Its row and its version stay, over a restart too. The save that turns it on signs it past its row.
/// Breaks: a turn off is refused. The version of before serves on. The row goes back. A zone that
/// answers nothing is signed.
#[test]
fn a_signed_zone_is_turned_off_and_on() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let row = disk.row(APEX);
    server
        .save("off", replace(META, &turned_off(&signed_for(14))))
        .unwrap();
    let stopped = Err(String::from("signed-before"));
    assert_eq!(server.serves(), stopped);
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.serves(), stopped);
    drop(server);
    let server = disk.start(T0);
    assert_eq!(server.serves(), stopped);
    assert_eq!(server.looks(), 0);
    assert_eq!(disk.row(APEX), row);
    assert_eq!(disk.files(), (true, false));
    // The table cannot go while the zone is off.
    let plain = replace(META, &turned_off(PLAIN));
    let refused = says(server.save("plain", plain).unwrap_err());
    assert!(
        refused.contains("was served signed or is held. The change "),
        "{refused}"
    );
    server.save("on", replace(META, &signed_for(14))).unwrap();
    assert!(server.serves().unwrap() > serial);
    assert!(server.zone().signed().is_some());
    assert_eq!(server.zone().soa().serial.value(), 2);

    // A zone that never served a signed answer.
    let disk = Disk::new();
    let server = disk.start(T0);
    server
        .save("off", replace(META, &turned_off(PLAIN)))
        .unwrap();
    let off = replace(META, &turned_off(&signed_for(14)));
    server.save("policy", off).unwrap();
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.looks(), 0);
    assert_eq!(disk.files(), (false, false));
    server.save("on", replace(META, &signed_for(14))).unwrap();
    assert!(server.zone().signed().is_some());
}

/// A held zone takes each edit that its key file allows, with no clock, no new version and no move of
/// the row, and it gives no answer after each of them. It does not leave the hold.
/// Breaks: an edit in a hold is refused. It is signed. The table is not compared with the key file.
#[test]
fn a_held_zone_takes_edits_and_stays_held() {
    let (disk, _) = Disk::signed();
    hold(&disk.dir, APEX);
    let server = disk.start(T0);
    let row = disk.row(APEX);
    let stands = |server: &Server, what: &str| {
        assert_eq!(server.serves(), Err(String::from("signing-held")), "{what}");
        assert_eq!(server.looks(), 0, "{what}");
        assert_eq!(disk.row(APEX), row, "{what}");
        assert_eq!(disk.files(), (true, false), "{what}");
        assert!(!disk.is_open(), "{what}");
    };
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.zone().soa().serial.value(), 2);
    stands(&server, "a record");
    server.save("days", replace(META, &signed_for(30))).unwrap();
    stands(&server, "the days");
    let other = replace(META, &with_algorithm(30, "ed25519"));
    let refused = says(server.save("other", other.clone()).unwrap_err());
    assert!(refused.contains("asks for other keys"), "{refused}");
    let refused = says(server.save("plain", replace(META, PLAIN)).unwrap_err());
    assert!(
        refused.contains("was served signed or is held. The change "),
        "{refused}"
    );
    stands(&server, "a refusal");
    // With no key file, the next key follows the table.
    std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
    server.save("free", other).unwrap();
    stands(&server, "no key file");
    drop(server);
    stands(&disk.start(T0), "a restart");
}

/// With another key file than the one that served last, nothing of the zone changes: no version, and
/// no other days. The zone serves on, and it can still be turned off.
/// Breaks: the days pass with any key file. The file is not compared before the draft.
#[test]
fn another_key_file_signs_no_change() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    disk.keys.put(&id(), &key(APEX).0);
    for (name, payload) in [
        ("record", replace(RECORDS, &records_at(APEX, 2, 9))),
        ("days", replace(META, &signed_for(30))),
    ] {
        let refused = says(server.save(name, payload).unwrap_err());
        assert!(refused.contains("not the one with which"), "{refused}");
        assert_eq!(server.serves(), Ok(serial), "{name}");
        assert_eq!(server.looks(), 0, "{name}");
    }
    let off = replace(META, &turned_off(&signed_for(14)));
    server.save("off", off).unwrap();
    assert!(server.serves().is_err());
}

/// A zone with a policy that never served a signed answer is free: it can take another form and lose
/// its table with no decision, so a start activates such a change.
/// Breaks: a key file or a policy protects the name. A start drops the staged change.
#[test]
fn a_zone_that_never_served_signed_is_free() {
    let disk = Disk::new();
    let server = disk.start(T0);
    // A clock with no proof of its time signs nothing, and a zone that is off asks none.
    let off = turned_off(&signed_for(14));
    server.save("policy", replace(META, &off)).unwrap();
    let other = turned_off(&with_algorithm(14, "ed25519"));
    server.save("form", replace(META, &other)).unwrap();
    crash_at_flip(&server, "staged", replace(META, PLAIN));
    drop(server);
    let server = disk.start(T0);
    assert_eq!(server.state("staged"), CommandState::Activated);
    assert_eq!(server.serves(), Ok(1));
    assert_eq!(server.looks(), 0);
}

/// Save `payload` as `name` on `server`, which stops right before the pointer moves.
fn crash_at_flip(server: &Server, name: &str, payload: Payload) {
    CRASH_BEFORE.set(Some(CrashBefore::Flip));
    let crashed = catch_unwind(AssertUnwindSafe(|| server.save(name, payload)));
    CRASH_BEFORE.set(None);
    assert!(crashed.is_err(), "{name}");
}

/// The files of the unsigned zone `other.test` at serial 1.
fn other_zone() -> Payload {
    let meta = "name = \"other.test\"\nkind = \"primary\"\n";
    Payload::Batch(vec![
        create("zones/other-test/zone.toml", meta),
        create("zones/other-test/records.zone", &records_at(OTHER, 1, 5)),
    ])
}

/// A free zone that loses its table and moves its own row in one save, alone and beside another
/// unsigned zone. It has a row, or none because it waited for its first signature. Each save works,
/// also after a stop between the rows and the pointer.
/// Break: such a save asks for a decision, and the store refuses one with no signed zone.
#[test]
fn a_free_zone_moves_its_row_with_no_decision() {
    for waits in [false, true] {
        for beside in [false, true] {
            for crashes in [false, true] {
                let what = format!("{waits}, {beside}, {crashes}");
                let mut disk = Disk::new();
                if waits {
                    let records = records_at(APEX, 1, 9);
                    disk.dir = adopted(&signed_for(14), &[(RECORDS, &records)]);
                }
                let server = disk.start(T0);
                server.save("other", other_zone()).unwrap();
                match waits {
                    true => assert!(server.serves().is_err(), "{what}"),
                    false => {
                        let off = turned_off(&signed_for(14));
                        server.save("policy", replace(META, &off)).unwrap();
                        assert!(!server.zone().enabled(), "{what}");
                    }
                }
                let mut parts = vec![
                    replace(META, PLAIN),
                    replace(RECORDS, &records_at(APEX, 2, 9)),
                ];
                parts.extend(beside.then(|| other_at(2)));
                let payload = Payload::Batch(parts);
                let server = match crashes {
                    true => {
                        crash_at_flip(&server, "plain", payload);
                        drop(server);
                        disk.start(T0)
                    }
                    false => {
                        server.save("plain", payload).unwrap();
                        server
                    }
                };
                assert_eq!(server.state("plain"), CommandState::Activated, "{what}");
                assert_eq!(server.serves(), Ok(2), "{what}");
                assert_eq!(disk.row(APEX).serial.value(), 2, "{what}");
                assert_eq!(answers(&server.live, OTHER), "serves", "{what}");
                let other = 1 + u32::from(beside);
                assert_eq!(disk.row(OTHER).serial.value(), other, "{what}");
            }
        }
    }
    // A zone that was made turned off has no row.
    let disk = Disk::new();
    let server = disk.start(T0);
    let meta = |text: &str| text.replace(APEX, OTHER);
    let new = Payload::Batch(vec![
        create(
            "zones/other-test/zone.toml",
            &meta(&turned_off(&signed_for(14))),
        ),
        create("zones/other-test/records.zone", &records_at(OTHER, 1, 5)),
    ]);
    server.save("new", new).unwrap();
    let on = replace("zones/other-test/zone.toml", &meta(PLAIN));
    server.save("on", on).unwrap();
    assert_eq!(answers(&server.live, OTHER), "serves");
    assert_eq!(disk.row(OTHER).serial.value(), 1);
}

/// A change of a held name, of one that left the signed state and of a zone that is off takes no
/// decision alone. A stop before the pointer moves takes it back, because no decision says that it
/// was judged.
/// Break: the start activates a staged change of such a name.
#[test]
fn a_staged_change_of_a_protected_name_goes_back() {
    for change in ["held", "left", "off"] {
        let disk = match change {
            "left" => Disk::new(),
            _ => Disk::signed().0,
        };
        match change {
            "held" => hold(&disk.dir, APEX),
            "left" => serve_signed(&disk.dir, APEX),
            _ => {}
        }
        let server = disk.start(T0);
        let runs = server.manager.generations.current().unwrap();
        let own = match change {
            "off" => replace(META, &turned_off(&signed_for(14))),
            _ => replace(RECORDS, &records_at(APEX, 2, 9)),
        };
        let before = server.serves();
        crash_at_flip(&server, "staged", own.clone());
        drop(server);
        let server = disk.start(T0);
        server.manager.settle_signing(at(40));
        let current = server.manager.generations.current().unwrap();
        assert_eq!(current, runs, "{change}");
        assert_eq!(server.state("staged"), CommandState::Failed, "{change}");
        assert_eq!(server.serves(), before, "{change}");
        server.save("again", own).unwrap();
    }
}

/// A zone that leaves a protected name for another one, with its first policy, has a target at each
/// name. Where its version is lost after the decision, the end of the other target says nothing of
/// it, and the version in memory is not published.
/// Break: the end of a target is looked up by the id of the zone alone.
#[test]
fn a_lost_version_beside_the_name_that_its_zone_left_is_not_published() {
    // It sorts after the old name.
    const NEW: &str = "example-new.test";
    let disk = Disk::new();
    serve_signed(&disk.dir, APEX);
    let server = disk.start(T0);
    server.save("other", other_zone()).unwrap();
    disk.keys.put(&id(), &key(NEW).0);
    let next = disk.path(Which::Next);
    let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let own = Arc::clone(&lost);
    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            std::fs::remove_file(&next).unwrap();
            own.store(true, Ordering::SeqCst);
        }));
    });
    let moves = Payload::Batch(vec![
        replace(META, &signed_for(14).replace(APEX, NEW)),
        replace(RECORDS, &records_at(NEW, 1, 9)),
        other_at(2),
    ]);
    let made = server.save("moves", moves);
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    assert!(lost.load(Ordering::SeqCst), "{made:?}");
    assert!(server.zone().signed().is_none(), "{made:?}");
    assert_eq!(server.zone().apex().to_string(), format!("{NEW}."));
    assert_ne!(answers(&server.live, NEW), "serves");
    assert_eq!(answers(&server.live, OTHER), "serves");
}

/// A signed zone takes a TTL of 4 days and no longer one, and so do a held zone, one that is turned
/// off and one that gets its first policy. A zone with no policy takes each.
/// It is the same for a zone that no turn reads whole.
/// Breaks: 4 days are refused. The rule asks only a zone that gets a version.
/// The rule reads a large source with a row in the ledger.
#[test]
fn a_signed_zone_refuses_a_long_ttl() {
    const LONG: u32 = 345_601;
    let refuses = |server: &Server, payload: Payload, what: &str| {
        let refused = says(server.save(&format!("long-{what}"), payload).unwrap_err());
        assert!(refused.contains("has a TTL of 345601"), "{what}: {refused}");
    };
    for large in [false, true] {
        let _hooked = Hooked;
        hooks::set_budget(large.then_some(TurnBudget::of_records(0)));
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        refuses(&server, with_ttl(2, LONG), "signed");
        assert_eq!(server.serves(), Ok(serial));
        server.save("fits", with_ttl(2, LONG - 1)).unwrap();
        assert!(server.serves().unwrap() > serial);
        server
            .save("off", replace(META, &turned_off(&signed_for(14))))
            .unwrap();
        refuses(&server, with_ttl(3, LONG), "off");
        drop(server);
        hold(&disk.dir, APEX);
        let server = disk.start(T0);
        refuses(&server, with_ttl(3, LONG), "held");
        server.save("held", with_ttl(3, LONG - 1)).unwrap();

        let disk = Disk::new();
        let server = disk.start(T0);
        server.save("plain", with_ttl(2, LONG)).unwrap();
        assert_eq!(server.serves(), Ok(2));
        refuses(&server, replace(META, &signed_for(14)), "first");
        assert_eq!(server.serves(), Ok(2));
    }
}

const OTHER: &str = "other.test";

/// The records of the unsigned zone `other.test` at `serial`.
fn other_at(serial: u32) -> Payload {
    let records = records_at(OTHER, serial, 5);
    replace("zones/other-test/records.zone", &records)
}

/// A change of a signed name that gives no version, beside an edit of a zone with no signature: a
/// stop at each step leaves both zones as they were, or both as the save asks for. The other zone
/// answers after each start, and its row is the one of what it serves.
/// Break: such a save has no decision, so a start drops it, and the row of the other zone is ahead.
#[test]
fn a_change_with_no_version_beside_an_unsigned_edit_is_whole() {
    for change in ["off", "held", "left", "left and held"] {
        for step in ["mark", "decision", "pointer"] {
            let what = format!("{change}, {step}");
            let disk = match change {
                "off" | "held" => Disk::signed().0,
                _ => Disk::new(),
            };
            let server = disk.start(T0);
            server.save("other", other_zone()).unwrap();
            drop(server);
            match change {
                "held" | "left and held" => hold(&disk.dir, APEX),
                "left" => serve_signed(&disk.dir, APEX),
                _ => {}
            }
            let own = match change {
                "off" => replace(META, &turned_off(&signed_for(14))),
                _ => replace(RECORDS, &records_at(APEX, 2, 9)),
            };
            let server = disk.start(T0);
            let before = (server.serves(), disk.row(APEX));
            match step {
                "mark" => CRASH_BEFORE.set(Some(CrashBefore::Mark)),
                "decision" => CRASH_BEFORE.set(Some(CrashBefore::Rows)),
                _ => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
                }),
            }
            let both = Payload::Batch(vec![own, other_at(2)]);
            let crashed = catch_unwind(AssertUnwindSafe(|| server.save("both", both.clone())));
            CRASH_BEFORE.set(None);
            BEFORE_POINTER.with(|hook| {
                if let Ok(mut hook) = hook.try_borrow_mut() {
                    hook.take();
                }
            });
            assert!(crashed.is_err(), "{what}");
            drop(server);

            let server = disk.start(T0);
            let (state, serial) = match step {
                "pointer" => (CommandState::Activated, 2),
                _ => (CommandState::Failed, 1),
            };
            assert_eq!(server.state("both"), state, "{what}");
            assert_eq!(answers(&server.live, OTHER), "serves", "{what}");
            assert_eq!(disk.row(OTHER).serial.value(), serial, "{what}");
            assert!(!disk.is_open(), "{what}");
            if state == CommandState::Failed {
                assert_eq!((server.serves(), disk.row(APEX)), before, "{what}");
                server.save("again", both).unwrap();
                assert_eq!(answers(&server.live, OTHER), "serves", "{what}");
                assert_eq!(disk.row(OTHER).serial.value(), 2, "{what}");
            }
            assert_eq!(server.looks(), 0, "{what}");
            assert_eq!(disk.row(APEX), before.1, "{what}");
            assert!(server.serves().is_err(), "{what}");
        }
    }
}

/// A stub zone can stand at the name of a primary that is turned off. A save that changes the primary
/// and takes the stub away is judged by the primary, whichever id comes first.
/// Break: the last zone at a name is the one of the pair, so the policy of the other one goes.
#[test]
fn a_stub_at_the_name_hides_no_signed_zone() {
    for stub in ["a-stub", "z-stub"] {
        for is_held in [false, true] {
            let what = format!("{stub}, {is_held}");
            let (disk, _) = Disk::signed();
            let server = disk.start(T0);
            let path = format!("zones/{stub}/zone.toml");
            let meta = "name = \"example.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.1\"]\n";
            let comes = || create(&path, meta);
            let goes = || Payload::DeleteFile {
                path: path.as_str().into(),
            };
            let of = |text: &str, stub: Payload| {
                Payload::Batch(vec![replace(META, &turned_off(text)), stub])
            };
            server.save("off", of(&signed_for(14), comes())).unwrap();
            drop(server);
            if is_held {
                hold(&disk.dir, APEX);
            }
            let server = disk.start(T0);
            let refused = says(server.save("plain", of(PLAIN, goes())).unwrap_err());
            assert!(
                refused.contains("was served signed or is held. The change "),
                "{what}: {refused}"
            );
            let nsec3 =
                signed_for(14).replace("enabled = true\n", "enabled = true\ndenial = \"nsec3\"\n");
            let denial = server.save("denial", of(&nsec3, goes()));
            match is_held {
                true => drop(denial.unwrap()),
                false => {
                    let refused = says(denial.unwrap_err());
                    assert!(refused.contains("keeps its algorithm"), "{what}: {refused}");
                    // The stub alone is no change of the signed zone.
                    server.save("gone", goes()).unwrap();
                }
            }
            // It comes back alone, and not beside the end of the signing.
            let plain = says(server.save("comes", of(PLAIN, comes())).unwrap_err());
            assert!(
                plain.contains("was served signed or is held. The change "),
                "{what}: {plain}"
            );
            server.save("back", comes()).unwrap();
        }
    }
}

/// Records that cannot be signed are told before a key file that does not read, also where the two
/// are of two zones.
/// Break: the key file of a zone is read before the records of the next one are asked.
#[test]
fn the_records_of_each_zone_come_before_the_first_key_file() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    server.save("new", new_zone_of(&disk)).unwrap();
    disk.keys.put(&id(), b"no key file");
    let long = format!(
        "{}long 345601 IN A 192.0.2.7\n",
        records_at("new.test", 2, 5)
    );
    let days = replace(META, &signed_for(30));
    let both = Payload::Batch(vec![
        days.clone(),
        replace("zones/new-test/records.zone", &long),
    ]);
    let refused = says(server.save("both", both).unwrap_err());
    assert!(
        refused.contains("new.test") && refused.contains("has a TTL of 345601"),
        "{refused}"
    );
    let refused = says(server.save("days", days).unwrap_err());
    assert!(refused.contains("example-test/keys.toml"), "{refused}");
    assert_eq!(server.serves(), Ok(serial));
}

/// The guard and the step that signs each read the key file, so one that changes before any of these
/// reads signs nothing.
/// Break: the step that signs does not compare the file with the one that served last.
#[test]
fn a_key_file_that_changes_after_the_guard_signs_nothing() {
    let mut words = Vec::new();
    for read in 1.. {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let row = disk.row(APEX);
        SWAP_AT.set(read);
        let made = server.edit("edit", 2, 9);
        // The edit opened the files fewer times, so it saw no other file.
        if SWAP_AT.replace(0) > 0 {
            made.unwrap();
            break;
        }
        words.push(says(made.unwrap_err()));
        // After the decision, the change goes back, and the name is held: the parent can name the key of
        // the file that is gone.
        if words[read - 1].contains("is not one that this change knows") {
            assert_eq!(server.serves(), Err(String::from("signing-held")));
            break;
        }
        assert_eq!(server.serves(), Ok(serial), "{read}: {words:?}");
        assert_eq!(disk.row(APEX), row, "{read}: {words:?}");
        assert_eq!(disk.files(), (true, false), "{read}: {words:?}");
    }
    // The words of that step, and not those of the guard.
    let of_the_step = |words: &&String| words.contains("that the zone was last served with");
    assert_ne!(words.iter().filter(of_the_step).count(), 0, "{words:?}");
}

/// Another algorithm in a held zone, with each state of its key file.
/// Breaks: each file that does not read counts as none. A file of a later build is replaced.
#[test]
fn a_held_zone_asks_its_key_file_for_another_algorithm() {
    let later = |octets: Vec<u8>| {
        let text = String::from_utf8(octets).unwrap();
        let next = text.replacen("version = 1", "version = 99", 1);
        assert_ne!(next, text);
        next.into_bytes()
    };
    for (file, words) in [
        (
            "own",
            Some("The algorithm of the key file is ecdsap256sha256"),
        ),
        ("later", Some("Put back a key file that this server reads")),
        ("step", Some("Try again")),
        ("none", None),
        ("damaged", None),
    ] {
        let (disk, _) = Disk::signed();
        hold(&disk.dir, APEX);
        let server = disk.start(T0);
        let own = disk.keys.octets(&id()).unwrap();
        match file {
            "later" => disk.keys.put(&id(), &later(own)),
            "step" => NOT_OPENED.set(Some(disk_fault())),
            "none" => std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap(),
            "damaged" => disk.keys.put(&id(), b"no key file"),
            _ => {}
        }
        let made = server.save("other", replace(META, &with_algorithm(14, "ed25519")));
        NOT_OPENED.set(None);
        match words {
            Some(words) => {
                let refused = says(made.unwrap_err());
                assert!(refused.contains(words), "{file}: {refused}");
            }
            None => drop(made.expect(file)),
        }
        assert_eq!(server.serves(), Err(String::from("signing-held")), "{file}");
    }
}
