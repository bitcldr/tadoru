//! A save that brings a new key file for one of its zones: the setting, the key file and the version
//! come together, and nothing of them stays where the save fails.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use super::super::rounds::new_zone_of;
use super::super::turns::outside;
use super::*;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::keys::brought::{BroughtKeys, KeysSaved};

type Saved = Result<KeysSaved, CommandError>;
type Makes<'a> = &'a mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>;

/// A zone that no policy signs, with its serial and the key file that it has.
struct Bare {
    disk: Disk,
    keys: Store,
    serial: u32,
    from: Option<KeyFileId>,
}

impl Bare {
    fn new(has_key: bool) -> Self {
        let disk = Disk::new();
        drop(disk.start(T0));
        let keys = Store::of(&disk);
        if !has_key {
            keys.take(CURRENT);
        }
        Self {
            serial: disk.row(APEX).serial.value(),
            from: keys.identity(CURRENT),
            disk,
            keys,
        }
    }

    fn start(&self) -> Server {
        self.disk
            .start_with(Clock::Synchronized, T0, self.keys.clone())
    }

    /// Each place names the version and the key file of `saved`.
    fn is_signed(&self, server: &Server, saved: &KeysSaved, case: &str) {
        let (key, serial) = (saved.keys.key, saved.keys.serial);
        assert!(serial > Some(self.serial), "{case}");
        assert_eq!(saved.problem, None, "{case}");
        assert_eq!(server.serves().ok(), serial, "{case}");
        assert!(server.zone().signed().is_some(), "{case}");
        assert_eq!(Some(self.disk.row(APEX).serial.value()), serial, "{case}");
        assert_eq!(self.disk.files(), (true, false), "{case}");
        assert_eq!(self.keys.loaded(), [CURRENT], "{case}");
        assert_eq!(self.keys.identity(CURRENT), Some(key), "{case}");
        assert_eq!(served_key_of(&self.disk), Some(key), "{case}");
        assert!(!self.disk.is_open(), "{case}");
    }

    /// The zone serves as it did, with no policy, and no file of a save is left.
    fn is_plain(&self, server: &Server, case: &str) {
        assert_eq!(server.serves(), Ok(self.serial), "{case}");
        assert!(server.zone().signed().is_none(), "{case}");
        assert!(server.zone().overrides().signing().is_none(), "{case}");
        assert_eq!(self.disk.files(), (false, false), "{case}");
        assert_eq!(self.keys.octets(NEXT), None, "{case}");
        assert_eq!(self.keys.identity(CURRENT), self.from, "{case}");
        assert_eq!(served_key_of(&self.disk), None, "{case}");
        assert!(!self.disk.is_open(), "{case}");
        assert!(held(server).is_empty(), "{case}");
    }
}

fn policy() -> Payload {
    replace(META, &signed_for(14))
}

fn keep_file(base: &KeyBase<'_>) -> Result<KeyFile, CommandError> {
    Ok(new_file(APEX, base.revision))
}

impl Server {
    fn save_keys(&self, name: &str, payload: Payload) -> Saved {
        self.save_keys_by(name, payload, ("a first key", None), &mut keep_file)
    }

    fn save_keys_by(
        &self,
        name: &str,
        payload: Payload,
        (what, retires): (&str, Option<KeyFileId>),
        make: Makes<'_>,
    ) -> Saved {
        let retires = retires.or_else(|| self.in_place());
        self.save_keys_as_asked(name, payload, (what, retires), make)
    }

    fn save_keys_as_asked(
        &self,
        name: &str,
        payload: Payload,
        asked: (&str, Option<KeyFileId>),
        make: Makes<'_>,
    ) -> Saved {
        self.save_keys_where(name, payload, asked, &mut |_| Ok(()), make)
    }

    fn save_keys_where(
        &self,
        name: &str,
        payload: Payload,
        (what, retires): (&str, Option<KeyFileId>),
        judge: &mut dyn FnMut(&KeyBase<'_>) -> Result<(), CommandError>,
        make: Makes<'_>,
    ) -> Saved {
        let keys = BroughtKeys {
            zone: id(),
            kind: KeysKind::NewKey,
            what,
            retires,
            judge,
            make,
        };
        let command = command(name, payload);
        self.manager.save_with_keys(&command, keys, at(20))
    }
}

/// The first policy of a zone, its first key file and its first version are one change, with a key
/// file in place or with none. The row of the save says the files that it changed and the key, and a
/// reader of the files gets no identity of a key file. A repeat gets the answer of the first run, also
/// after a later save and a start. Another question with the same id is refused.
/// Breaks: the save looks for the key file in place. The row has the changes alone. The answer reads the
/// zone of now. The words of the question are not compared.
#[test]
fn a_save_brings_the_first_key_of_a_zone() {
    for has_key in [false, true] {
        let case = format!("{has_key}");
        let zone = Bare::new(has_key);
        let server = zone.start();
        let done = server.save_keys("policy", policy()).unwrap();
        zone.is_signed(&server, &done, &case);
        assert_eq!(server.live.revision(), done.revision, "{case}");
        assert_eq!(server.state("policy"), CommandState::Activated, "{case}");
        let row = server.row("policy");
        let keys = KeysRow::of(&row).unwrap();
        assert_eq!(keys.key, *done.keys.key.octets(), "{case}");
        assert_eq!(
            (keys.serial, keys.retired.is_some()),
            (done.keys.serial, has_key)
        );
        let text = row.changes.unwrap();
        let changes = settings::changes::Changes::from_text(&text).unwrap();
        assert_eq!(changes.files.len(), 1, "{case}: {text}");
        let hex = keys.key.map(|octet| format!("{octet:02x}")).concat();
        assert!(text.contains(&hex), "{case}");
        assert!(!changes.to_text().unwrap().contains(&hex), "{case}");

        server.edit("edit", 5, 9).unwrap();
        assert_eq!(zone.keys.identity(CURRENT), Some(done.keys.key), "{case}");
        let never = &mut |_: &KeyBase<'_>| panic!("a repeat makes no key");
        let ask = ("a first key", None);
        let again = server.save_keys_by("policy", policy(), ask, never);
        assert_eq!(again.unwrap(), done, "{case}");
        let other = server.save_keys_by("policy", policy(), ("other", None), never);
        let says = other.unwrap_err().to_string();
        assert!(says.contains("names another command"), "{case}: {says}");
        assert!(server.save_keys("edit", policy()).is_err(), "{case}");
        drop(server);
        let server = zone.start();
        let again = server.save_keys("policy", policy()).unwrap();
        assert_eq!(again, done, "{case}");
        let renewed = server.renew(T0 + 12 * DAY);
        assert!(
            matches!(renewed, crate::command::Renewed::Moved { .. }),
            "{case}: {renewed:?}"
        );
    }
}

/// The key is made once, and the turns with no lock between them use it. Nothing of the save is on the
/// disk or in the ledger while a run goes on.
/// Breaks: each turn makes a key. The row comes before the run.
#[test]
fn a_save_with_keys_signs_with_no_lock() {
    let zone = Bare::new(false);
    let server = zone.start();
    let (keys, next) = (zone.keys.clone(), zone.disk.path(Which::Next));
    let (_hooked, runs) = outside(move |manager, run| {
        let own = CommandId::new("policy").unwrap();
        assert!(manager.control.get(&own).unwrap().is_none());
        assert!(keys.names().is_empty() && !next.exists());
        if run > 1 {
            return;
        }
        let note = replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n"));
        manager.submit(command("note", note), at(20)).unwrap();
    });
    let mut made = 0;
    let done = server
        .save_keys_by("policy", policy(), ("a first key", None), &mut |base| {
            made += 1;
            keep_file(base)
        })
        .unwrap();
    assert_eq!(made, 1);
    assert!(runs.get() > 1);
    zone.is_signed(&server, &done, "outside");
}

/// The reason for the new key goes while the version is signed. The turn that writes asks for it again,
/// so the save is refused, and nothing of it stays.
/// Break: the caller is asked once.
#[test]
fn a_save_with_keys_asks_for_its_reason_again() {
    let zone = Bare::new(false);
    let server = zone.start();
    let is_gone = Rc::new(Cell::new(false));
    let gone = Rc::clone(&is_gone);
    let (_hooked, _) = outside(move |_, _| gone.set(true));
    let refused = server.save_keys_where(
        "k",
        policy(),
        ("a first key", None),
        &mut |_| match is_gone.get() {
            false => Ok(()),
            true => Err(CommandError::Storage(StoreError::Failed {
                operation: "changing a key",
                problem: String::from("the reason is gone"),
            })),
        },
        &mut keep_file,
    );
    let says = refused.unwrap_err().to_string();
    assert!(says.contains("the reason is gone"), "{says}");
    zone.is_plain(&server, "refused");
}

/// A zone at a held name gets no version, so a save that brings keys for it is refused. The hold, the key
/// file and the settings stay as they are, also after a start.
/// Break: an unused key is dropped with no word.
#[test]
fn a_save_brings_no_key_for_a_held_name() {
    let zone = Zoned::new();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let mut server = zone.start();
    let names = zone.keys.names();
    let policy = server.zone().overrides().signing().cloned();
    for name in ["k", "k2"] {
        let refused = server.save_keys(name, replace(META, &signed_for(30)));
        let says = refused.unwrap_err().to_string();
        assert!(says.contains("no signed version"), "{says}");
        assert_eq!(server.state(name), CommandState::Failed);
        assert!(doubts::is_held(&server));
        assert!(server.serves().is_err());
        assert_eq!(zone.keys.names(), names);
        assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
        assert!(policy.is_some() && server.zone().overrides().signing() == policy.as_ref());
        assert!(!zone.disk.is_open());
        drop(server);
        server = zone.start();
    }
}

/// Other days alone make no version, and with a new key file they do. The file that leaves stays under
/// its retired name, and a save that does not name it is refused.
/// Breaks: the zone is taken over as it is. The target names no retired file. The new file goes over the
/// old one.
#[test]
fn other_days_with_a_new_key_give_a_version() {
    let zone = Zoned::new();
    let old = zone.keys.octets(CURRENT).unwrap();
    let server = zone.start();
    let days = || replace(META, &signed_for(30));
    let refused = server.save_keys_as_asked("k", days(), ("a new key", None), &mut keep_file);
    let says = refused.unwrap_err().to_string();
    assert!(says.contains("under another name"), "{says}");
    assert!(zone.keys.octets(CURRENT).as_ref() == Some(&old));
    assert_eq!(server.serves(), Ok(zone.serial));
    zone.is_clean("refused");

    let done = server.save_keys("days", days()).unwrap();
    assert!(done.keys.serial > Some(zone.serial));
    let row = KeysRow::of(&server.row("days")).unwrap();
    assert!(zone.keys.octets(&row.retired.unwrap()) == Some(old));
    let is_served = |server: &Server| {
        assert_eq!(server.serves().ok(), done.keys.serial);
        assert_eq!(zone.keys.identity(CURRENT), Some(done.keys.key));
        assert_eq!(zone.served_key(), Some(done.keys.key));
        zone.is_clean("saved");
    };
    is_served(&server);
    drop(server);
    is_served(&zone.start());
}

/// A save that is refused leaves the zone with no policy, no version and no key file, and its row says
/// so. The next save works.
/// Breaks: a key for a zone that the save does not sign is dropped with no word. The new file is not
/// compared with its place. The prepared file stays.
#[test]
fn a_save_with_keys_that_is_refused_leaves_nothing() {
    let more = || replace("zones/lab-test/zone.toml", &format!("{LAB}# more\n"));
    let plain = || replace(RECORDS, &records_at(APEX, 2, 9));
    for case in [
        "another zone",
        "no policy",
        "the caller",
        "the revision",
        "the apex",
        "a key file of a person",
        "the room",
        "the clock",
        "the last look",
        "prepare",
    ] {
        let zone = Bare::new(true);
        let server = zone.start();
        let payload = match case {
            "another zone" => more(),
            "no policy" => plain(),
            _ => policy(),
        };
        match case {
            "a key file of a person" => zone.keys.put(CURRENT, b"no key file".to_vec()),
            "the room" => {
                let served = server.spent();
                let reserve = server.live.record_reserve();
                reserve.set(zone::MAX_SET_RECORDS - served + 1);
            }
            "the clock" => server.hands.wall.store(T0 - DAY, Ordering::SeqCst),
            "the last look" => {
                let hands = Arc::clone(&server.hands);
                zone.keys.before("prepare", move || {
                    hands.looks.store(4, Ordering::SeqCst);
                    let back = 0_u64.wrapping_sub(40 * DAY);
                    hands.steps.store(back, Ordering::SeqCst);
                });
            }
            "prepare" => zone.keys.fail("prepare", STEP, usize::MAX),
            _ => {}
        }
        let retires = match case {
            "a key file of a person" => None,
            _ => server.in_place(),
        };
        let refused = server
            .save_keys_as_asked(
                "k",
                payload,
                ("a first key", retires),
                &mut |base| match case {
                    "the caller" => Err(CommandError::Storage(StoreError::Failed {
                        operation: "changing a key",
                        problem: String::from("the reason is gone"),
                    })),
                    "the revision" => Ok(new_file(APEX, base.revision + 1)),
                    "the apex" => Ok(new_file("other.test", base.revision)),
                    _ => keep_file(base),
                },
            )
            .unwrap_err();
        let is_open = matches!(refused, CommandError::NotSettled { .. });
        assert!(!is_open, "{case}: {refused:?}");
        if server.has_row("k") {
            assert_eq!(server.state("k"), CommandState::Failed, "{case}");
        }
        server.live.record_reserve().set(0);
        server.hands.wall.store(T0, Ordering::SeqCst);
        server.hands.steps.store(0, Ordering::SeqCst);
        zone.keys.heal();
        zone.keys
            .put(CURRENT, zone.disk.keys.octets(&id()).unwrap());
        zone.is_plain(&server, case);
        drop(server);
        let server = zone.start();
        zone.is_plain(&server, case);
        let done = server.save_keys("k2", policy()).unwrap();
        zone.is_signed(&server, &done, case);
    }
}

/// A stop of the server before the decision, with the key file prepared: the start deletes it with the
/// version and the revision, and the row says `failed`. So does the same process, once it knows that
/// nothing was decided.
/// Breaks: the prepared key file stays. The row ends before the file went.
#[test]
fn a_stop_before_the_decision_leaves_no_key_file() {
    for has_key in [false, true] {
        for step in ["mark", "rows", "a start", "a pass"] {
            let case = format!("{has_key}, {step}");
            let zone = Bare::new(has_key);
            let server = zone.start();
            let crash = match step {
                "mark" => Some(CrashBefore::Mark),
                "rows" => Some(CrashBefore::Rows),
                _ => {
                    stop_proofs(&zone.disk, None);
                    server.store(state::SerialWitness::fail_next_write);
                    None
                }
            };
            CRASH_BEFORE.with(|at| at.set(crash));
            let done = catch_unwind(AssertUnwindSafe(|| server.save_keys("k", policy())));
            CRASH_BEFORE.with(|at| at.set(None));
            assert_eq!(done.is_err(), crash.is_some(), "{case}");
            assert!(zone.keys.octets(NEXT).is_some(), "{case}");
            assert_eq!(zone.disk.files(), (false, true), "{case}");
            let left = (step == "a pass").then_some(server);
            if crash.is_none() {
                let_proofs(&zone.disk);
            }
            let server = left.unwrap_or_else(|| zone.start());
            server.manager.settle_signing(at(40));
            let row = server.row("k");
            assert_eq!(row.state, CommandState::Failed, "{case}");
            assert!(!zone.disk.has(row.revision.unwrap()), "{case}");
            zone.is_plain(&server, &case);
            assert!(server.save_keys("k", policy()).is_err(), "{case}");
            let done = server.save_keys("k2", policy()).unwrap();
            zone.is_signed(&server, &done, &case);
        }
    }
}

/// A prepared key file that does not go keeps the row of the save open, and the server starts all the
/// same. The next start ends both.
/// Break: the row says `failed` with the file there.
#[test]
fn a_prepared_key_file_that_stays_keeps_the_save_open() {
    let zone = Bare::new(false);
    let server = zone.start();
    CRASH_BEFORE.with(|at| at.set(Some(CrashBefore::Rows)));
    let done = catch_unwind(AssertUnwindSafe(|| server.save_keys("k", policy())));
    CRASH_BEFORE.with(|at| at.set(None));
    assert!(done.is_err());
    drop(server);
    zone.keys.fail("discard", STEP, usize::MAX);
    let server = zone.start();
    assert_eq!(server.serves(), Ok(zone.serial));
    assert!(zone.keys.octets(NEXT).is_some());
    assert_ne!(server.state("k"), CommandState::Failed);
    drop(server);
    zone.keys.heal();
    let server = zone.start();
    assert_eq!(server.state("k"), CommandState::Failed);
    zone.is_plain(&server, "healed");
}

/// A stop at each step after the decision: the start gives the policy, the key file and the version,
/// all three, and so does the start after it.
/// Breaks: the walk of a save looks at no key file. The end of the save leaves the prepared file.
#[test]
fn a_start_ends_a_save_with_keys_from_each_step() {
    for has_key in [false, true] {
        for step in [
            "the decision",
            "the rename",
            "the sync of the rename",
            "the pointer",
            "the result",
        ] {
            let case = format!("{has_key}, {step}");
            let zone = Bare::new(has_key);
            let server = zone.start();
            match step {
                "the decision" => {
                    stop_proofs(&zone.disk, None);
                    server.store(state::SerialWitness::fail_next_write_after_commit);
                }
                "the rename" => zone.keys.fail("commit", STEP, usize::MAX),
                "the sync of the rename" => zone.keys.fail_the_sync(),
                "the pointer" => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
                }),
                _ => BEFORE_SETTLE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|| panic!("the crash of the test")));
                }),
            }
            let done = catch_unwind(AssertUnwindSafe(|| server.save_keys("k", policy())));
            BEFORE_POINTER.with(|hook| {
                if let Ok(mut hook) = hook.try_borrow_mut() {
                    hook.take();
                }
            });
            BEFORE_SETTLE.with(|hook| hook.borrow_mut().take());
            if let Ok(done) = done {
                let is_open = matches!(done, Err(CommandError::NotSettled { .. }));
                assert!(is_open, "{case}: {done:?}");
            }
            drop(server);
            zone.keys.heal();
            if step == "the decision" {
                let_proofs(&zone.disk);
            }
            let mut last = None;
            for _ in 0..2 {
                let server = zone.start();
                let done = server.save_keys("k", policy()).unwrap();
                zone.is_signed(&server, &done, &case);
                assert_eq!(server.live.revision(), done.revision, "{case}");
                assert_eq!(*last.get_or_insert_with(|| done.clone()), done, "{case}");
            }
        }
    }
}

/// Whether the zone `new.test` is in the set of the clients and answers. A built-in zone covers its
/// name where it is not.
fn serves_new(server: &Server) -> bool {
    let zones = server.live.snapshot().zones.clone();
    let new = zones.iter().find(|zone| zone.id().as_str() == "new-test");
    new.is_some_and(|zone| zone.stopped().is_none())
}

/// A person puts another key file in place after the decision. Before the pointer the whole save fails,
/// with its new zone. After it only the zone of the key fails, and the new zone of the save serves. The
/// file of the person stays in both, and no later version is signed with another key than the last one.
/// Breaks: the key file in place is not compared. The whole save fails after the pointer.
#[test]
fn another_key_file_in_place_ends_the_keys_of_a_save() {
    for is_after in [false, true] {
        let case = format!("{is_after}");
        let zone = Zoned::new();
        let server = zone.start();
        let Payload::Batch(mut parts) = new_zone_of(&zone.disk) else {
            panic!("the files of a zone");
        };
        parts.push(replace(META, &signed_for(30)));
        let person = octets_of(&new_file(APEX, 7));
        if is_after {
            let (keys, file) = (zone.keys.clone(), person.clone());
            BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |_| keys.put(CURRENT, file.clone())));
            });
        } else {
            zone.keys.fail("commit", STEP, usize::MAX);
        }
        let done = server.save_keys("k", Payload::Batch(parts));
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        if !is_after {
            let is_open = matches!(done, Err(CommandError::NotSettled { .. }));
            assert!(is_open, "{case}: {done:?}");
            zone.keys.put(CURRENT, person.clone());
            zone.keys.heal();
            server.manager.settle_signing(at(40));
        }
        assert_eq!(zone.keys.octets(CURRENT), Some(person), "{case}");
        assert!(!zone.disk.is_open(), "{case}");
        assert!(held(&server).is_empty(), "{case}");
        let state = match is_after {
            true => CommandState::Activated,
            false => CommandState::Failed,
        };
        assert_eq!(server.state("k"), state, "{case}: {:?}", server.row("k"));
        assert_eq!(serves_new(&server), is_after, "{case}");
        assert!(server.serves().is_err(), "{case}");
        drop(server);
        let server = zone.start();
        assert!(server.serves().is_err(), "{case}");
        assert_eq!(serves_new(&server), is_after, "{case}");
    }
}
