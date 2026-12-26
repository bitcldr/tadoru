//! The holds of a start, with real keys and the real store.

use std::panic::{AssertUnwindSafe, catch_unwind};

use state::HoldWord;

use super::*;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::show::{ShownState, SignWarning};

/// What a person did to the files while the server was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByHand {
    Nothing,
    NoTable,
    Deleted,
    Secondary,
    TurnedOff,
    /// The table asks for another algorithm than the key file has.
    Table,
    OtherKey,
    /// The key file of another name.
    KeyOfAnotherName,
    KeyGone,
    KeyDamaged,
    /// The table goes, and the key file is another one.
    NoTableAndOtherKey,
    NoTableAndNoKey,
}

/// Each change, with the word of the hold that it needs, or `None` where the zone stays as it is.
const CHANGES: [(ByHand, Option<HoldWord>); 12] = [
    (ByHand::Nothing, None),
    (ByHand::NoTable, Some(HoldWord::Node)),
    (ByHand::Deleted, Some(HoldWord::Node)),
    (ByHand::Secondary, Some(HoldWord::Node)),
    (ByHand::TurnedOff, None),
    (ByHand::Table, None),
    (ByHand::OtherKey, Some(HoldWord::Archive)),
    (ByHand::KeyOfAnotherName, Some(HoldWord::None)),
    (ByHand::KeyGone, None),
    (ByHand::KeyDamaged, None),
    (ByHand::NoTableAndOtherKey, Some(HoldWord::Archive)),
    (ByHand::NoTableAndNoKey, Some(HoldWord::None)),
];

impl ByHand {
    fn make(self, disk: &Disk) {
        let root = disk.dir.path().join("config");
        let meta = |text: &str| std::fs::write(root.join(META), text).unwrap();
        let no_key = || std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
        match self {
            ByHand::Nothing => {}
            ByHand::NoTable => meta(PLAIN),
            ByHand::Deleted => std::fs::remove_dir_all(root.join(META).parent().unwrap()).unwrap(),
            ByHand::Secondary => {
                std::fs::remove_file(root.join(RECORDS)).unwrap();
                meta(
                    "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
                );
            }
            ByHand::TurnedOff => {
                meta(&signed_for(14).replacen("kind =", "enabled = false\nkind =", 1))
            }
            ByHand::Table => meta(&with_another_algorithm()),
            ByHand::OtherKey => disk.keys.put(&id(), &key(APEX).0),
            ByHand::KeyOfAnotherName => disk.keys.put(&id(), &key("lab.test").0),
            ByHand::KeyGone => no_key(),
            ByHand::KeyDamaged => disk.keys.put(&id(), b"no key file"),
            ByHand::NoTableAndOtherKey => {
                ByHand::NoTable.make(disk);
                ByHand::OtherKey.make(disk);
            }
            ByHand::NoTableAndNoKey => {
                ByHand::NoTable.make(disk);
                ByHand::KeyGone.make(disk);
            }
        }
    }
}

fn with_another_algorithm() -> String {
    signed_for(14).replace(
        "enabled = true\n",
        "enabled = true\nalgorithm = \"ed25519\"\n",
    )
}

/// Each hold of the store, with its word and its time.
pub(super) fn holds(disk: &Disk) -> Vec<(Vec<u8>, HoldWord, UnixSeconds)> {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    let rows = store.read_all().unwrap().signing;
    let hold = |hold: state::SigningHold| (hold.apex, hold.word, hold.since);
    rows.holds.into_iter().map(hold).collect()
}

/// Whether `says` is an answer of a held name. A secondary with no copy names that first, and gives
/// the same answer.
fn is_shut(says: &str) -> bool {
    ["signing-held", "unloaded"].contains(&word(says))
}

/// Take the pointer away, so the next start adopts the files as they are.
fn without_the_pointer(disk: &Disk) {
    let pointer = state_root(&disk.dir)
        .join(crate::generation::DIRECTORY)
        .join("current");
    std::fs::remove_file(pointer).unwrap();
}

/// Give the pointer a generation of the files as they are with the server stopped, so nothing holds a
/// name on the way: the start finds that generation as one that a person put there.
fn adopt_while_stopped(disk: &Disk) {
    without_the_pointer(disk);
    crate::command::witness::tests::offline(&disk.dir, NOW + 5, |manager| {
        manager.adopt(at(5)).unwrap().unwrap();
    });
}

/// A start holds each name that was served signed and that its set does not serve signed with the same
/// key file, before it serves, whichever way the set came. The next start writes nothing, and no time
/// ends the hold. A zone whose table alone differs serves on.
/// Breaks: the start does not look where a pointer is there, or where none is. Another key file is no
/// cause. The table is one. A zone that is turned off counts as gone. The key file of another name
/// counts as damaged. Each hold has the word of this node.
#[test]
fn a_start_holds_a_name_that_it_does_not_serve_signed() {
    for (change, hold) in CHANGES {
        for has_pointer in [true, false] {
            let what = format!("{change:?}, {has_pointer}");
            let (disk, serial) = Disk::signed();
            change.make(&disk);
            match has_pointer {
                true if change != ByHand::Nothing => adopt_while_stopped(&disk),
                true => {}
                false => without_the_pointer(&disk),
            }
            assert!(holds(&disk).is_empty(), "{what}");
            let server = disk.start(T0);
            let held = holds(&disk);
            let words: Vec<_> = held
                .iter()
                .map(|(apex, word, _)| (apex.clone(), *word))
                .collect();
            let expected: Vec<_> = hold.map(|word| (wire(APEX), word)).into_iter().collect();
            assert_eq!(words, expected, "{what}");
            let says = answers(&server.live, APEX);
            match hold {
                Some(_) => assert!(is_shut(&says), "{what}: {says}"),
                None if change == ByHand::TurnedOff => assert_ne!(says, "serves", "{what}"),
                None => {
                    assert_eq!(
                        server.zone().served_soa().serial.value(),
                        serial,
                        "{what}: {says}"
                    );
                }
            }
            drop(server);
            let later = T0 + 40 * DAY;
            let server = disk.start(later);
            assert_eq!(holds(&disk), held, "{what}");
            let says = answers(&server.live, APEX);
            assert_eq!(is_shut(&says), hold.is_some(), "{what}: {says}");
        }
    }
}

type Published = Vec<(String, usize)>;

thread_local! {
    /// What a client gets of `example.test` from each set that a start published on this thread, and
    /// how many holds the store had then. `None` where no test asks for it.
    static PUBLISHED: std::cell::RefCell<Option<Published>> = const { std::cell::RefCell::new(None) };
    /// Whether the next start makes its first generation by a save and not by an adoption.
    pub(super) static FIRST_SAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Keep what `snapshot` answers right before it serves, with the holds in the store at `root`.
pub(super) fn published(root: &std::path::Path, snapshot: &Snapshot) {
    PUBLISHED.with_borrow_mut(|all| {
        let Some(all) = all else {
            return;
        };
        let name = dns_proto::Name::from_text(APEX).unwrap();
        let zone = snapshot.zones.covering_query(&name);
        let says = zone.map_or("nothing", |zone| zone.stopped().unwrap_or("serves"));
        let store = state::testing::witness(root).unwrap();
        let holds = store.read_all().unwrap().signing.holds.len();
        all.push((String::from(word(says)), holds));
    });
}

/// Each set that a start serves, the first one too, has the stop of the held name, and the store has the
/// hold by then. An adoption and a first save publish it themselves, and the replay publishes no second one
/// where the revision serves already and no zone changed.
/// Breaks: the first set is made before the hold. A first generation by a save holds nothing. A start
/// with a pointer holds only after the replay.
#[test]
fn the_first_set_of_a_start_has_the_hold() {
    for way in ["adoption", "first save", "pointer"] {
        let (disk, _) = Disk::signed();
        ByHand::OtherKey.make(&disk);
        if way != "pointer" {
            without_the_pointer(&disk);
        }
        FIRST_SAVE.set(way == "first save");
        PUBLISHED.set(Some(Vec::new()));
        drop(disk.start(T0));
        let sets = PUBLISHED.take().unwrap();
        assert_eq!(sets, [(String::from("signing-held"), 1)], "{way}");
    }
}

/// A `zone.toml` that does not read holds back no hold of another name, and the name that it can belong
/// to gets no hold and no answer.
/// Breaks: one file that does not read ends the look. A name with no zone is held beside such a file.
#[test]
fn a_file_that_does_not_read_hides_no_other_hold() {
    for (change, is_held) in [
        (ByHand::OtherKey, true),
        (ByHand::NoTable, true),
        (ByHand::Deleted, false),
    ] {
        let (disk, _) = Disk::signed();
        change.make(&disk);
        if change != ByHand::OtherKey {
            adopt_while_stopped(&disk);
        }
        let root = state_root(&disk.dir).join(crate::generation::DIRECTORY);
        let current = std::fs::read_link(root.join("current"))
            .map(|target| root.join(target))
            .unwrap_or_else(|_| {
                let text = std::fs::read_to_string(root.join("current")).unwrap();
                root.join(text.trim())
            });
        let lab = current.join("zones/lab-test/zone.toml");
        let good = std::fs::read(&lab).unwrap();
        std::fs::write(&lab, "not the file of the record").unwrap();
        let manager = ConfigManager::open(&roots_of(&disk.dir)).unwrap();
        let files = disk.keys.clone();
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(files.clone())));
        manager.witness().open_witness(at(10)).unwrap();
        manager.zones().signing().hold_at_start(at(10)).unwrap();
        assert_eq!(holds(&disk).len(), usize::from(is_held), "{change:?}");
        drop(manager);
        std::fs::write(&lab, good).unwrap();
        let server = disk.start(T0);
        assert_eq!(
            server.serves(),
            Err(String::from("signing-held")),
            "{change:?}"
        );
        assert_eq!(holds(&disk).len(), 1, "{change:?}");
    }
}

/// A key file of a name that never served signed makes no hold.
/// Break: a key file makes a name one that was served signed.
#[test]
fn a_key_that_never_signed_holds_nothing() {
    let disk = Disk::new();
    drop(disk.start(T0));
    ByHand::Deleted.make(&disk);
    without_the_pointer(&disk);
    drop(disk.start(T0));
    assert!(holds(&disk).is_empty());
}

/// An adoption writes the hold before its pointer, so a cut before the pointer leaves the hold and no
/// set that serves.
/// Break: the hold comes after the flip.
#[test]
fn the_hold_is_there_before_the_pointer() {
    let (disk, _) = Disk::signed();
    ByHand::NoTable.make(&disk);
    without_the_pointer(&disk);
    CRASH_BEFORE.set(Some(CrashBefore::Flip));
    let crashed = catch_unwind(AssertUnwindSafe(|| disk.start(T0)));
    CRASH_BEFORE.set(None);
    assert!(crashed.is_err());
    assert_eq!(holds(&disk).len(), 1);
}

/// A hold that the store does not show stands for this run all the same: the zone answers nothing and
/// the rest of the server does. The next start writes it.
/// Breaks: the name is held only where the store says it. A read of the store lets it go.
#[test]
fn a_hold_that_the_store_does_not_take_stands_for_the_run() {
    let abort = "BEGIN SELECT RAISE(ABORT, 'no room'); END";
    // The row that the trigger adds is of no name, so each later read of the store fails.
    let unread = "BEGIN INSERT INTO signing_waits
                      (apex, name, kind, needed_ms, proved_ms, boot_id, boot_ms)
                  VALUES (x'ff', 'x', 'ds', 0, 0, zeroblob(16), 0); END";
    for (trigger, is_written) in [
        (
            format!("CREATE TRIGGER broken BEFORE INSERT ON signing_holds {abort}"),
            false,
        ),
        (
            format!("CREATE TRIGGER broken AFTER INSERT ON signing_holds {unread}"),
            true,
        ),
    ] {
        let (disk, _) = Disk::signed();
        ByHand::OtherKey.make(&disk);
        disk.outside(&trigger);
        let server = disk.start(T0);
        assert_eq!(
            server.serves(),
            Err(String::from("signing-held")),
            "{is_written}"
        );
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{is_written}");
        let signing = server.manager.zones().signing();
        let shown = signing.shown(&id(), Clock::Synchronized, None).unwrap();
        assert_eq!(shown.state, ShownState::Held, "{is_written}");
        // Another command reads the store again, and that shows no hold.
        let _ = server.save("note", crate::command::journal::updates::tests::note());
        assert_eq!(
            server.serves(),
            Err(String::from("signing-held")),
            "{is_written}"
        );
        drop(server);
        disk.outside("DROP TRIGGER broken; DELETE FROM signing_waits");
        assert_eq!(holds(&disk).len(), usize::from(is_written));
        let server = disk.start(T0 + 60);
        assert_eq!(
            server.serves(),
            Err(String::from("signing-held")),
            "{is_written}"
        );
        assert_eq!(holds(&disk).len(), 1);
    }
}

/// Where the table alone differs, the zone serves on, the answer names the difference, no new version
/// is made, and the edit that brings the table back passes.
/// Breaks: the name is held. Nothing names the difference. The edit back is refused. The table is named
/// beside another key file too.
#[test]
fn a_table_that_differs_from_the_keys_is_named_and_can_come_back() {
    let (disk, serial) = Disk::signed();
    ByHand::Table.make(&disk);
    without_the_pointer(&disk);
    let server = disk.start(T0);
    let warnings = |server: &Server| {
        let signing = server.manager.zones().signing();
        let mut warnings = signing
            .shown(&id(), Clock::Synchronized, None)
            .unwrap()
            .warnings;
        warnings.retain(|one| !matches!(one, SignWarning::ExpireTooLong { .. }));
        warnings
    };
    assert_eq!(server.serves(), Ok(serial));
    assert_eq!(warnings(&server), [SignWarning::OtherPolicy]);
    server.edit("edit", 2, 9).unwrap_err();
    assert_eq!(server.serves(), Ok(serial));
    server.save("back", replace(META, &signed_for(14))).unwrap();
    assert_eq!(warnings(&server), []);
    assert_eq!(server.serves(), Ok(serial));
    server.edit("edit-2", 3, 9).unwrap();
    // The key file goes while the server runs.
    ByHand::KeyGone.make(&disk);
    assert_eq!(warnings(&server), [SignWarning::OtherKeyFile]);
    drop(server);
    // Beside another key file, nothing says which table is the right one.
    let (disk, _) = Disk::signed();
    ByHand::Table.make(&disk);
    ByHand::OtherKey.make(&disk);
    without_the_pointer(&disk);
    let server = disk.start(T0);
    assert_eq!(warnings(&server), [SignWarning::OtherKeyFile]);
}

/// The table of `example.test` with the algorithm and the denial of `lines`.
fn table(lines: &str) -> String {
    let enabled = "enabled = true\n";
    signed_for(14).replace(enabled, &format!("{enabled}{lines}"))
}

const BOTH: &str = "algorithm = \"ed25519\"\ndenial = \"nsec3\"\n";
const DENIAL: &str = "denial = \"nsec3\"\n";
const ALGORITHM: &str = "algorithm = \"ed25519\"\n";

/// A table that was wrong at a start comes back in one save, also with its denial, and the version that
/// serves stays. Where the zone has no version, the save makes one at once.
/// Breaks: the denial never comes back. A zone that waits for its signature gets no version.
#[test]
fn a_wrong_table_of_a_start_comes_back_in_one_save() {
    for lines in [ALGORITHM, DENIAL, BOTH] {
        for has_version in [true, false] {
            let what = format!("{lines}, {has_version}");
            let (disk, serial) = Disk::signed();
            std::fs::write(disk.dir.path().join("config").join(META), table(lines)).unwrap();
            without_the_pointer(&disk);
            if !has_version {
                std::fs::remove_file(disk.path(Which::Committed)).unwrap();
            }
            let server = disk.start(T0);
            assert_eq!(server.serves().is_ok(), has_version, "{what}");
            let back = server.save("back", replace(META, &signed_for(14)));
            match (has_version, lines) {
                (true, _) => {
                    back.expect(&what);
                    assert_eq!(server.serves(), Ok(serial), "{what}");
                }
                (false, ALGORITHM) => {
                    back.expect(&what);
                    assert!(server.serves().unwrap() >= serial, "{what}");
                    assert!(server.zone().signed().is_some(), "{what}");
                }
                (false, _) => drop(back.expect_err(&what)),
            }
        }
    }
}

/// A start with a wrong table and another record has no version that it can serve. The refusal of the
/// old table names the step that helps, and that step makes a version.
/// Breaks: the refusal asks for both values again. The log says that the zone serves.
#[test]
fn a_wrong_table_beside_another_record_names_the_step_that_helps() {
    let (disk, serial) = Disk::signed();
    let root = disk.dir.path().join("config");
    std::fs::write(root.join(META), table(BOTH)).unwrap();
    std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
    without_the_pointer(&disk);
    let mut started = None;
    let log = crate::testing::logged(|| started = Some(disk.start(T0)));
    assert!(
        log.contains("only where its records did not change"),
        "{log}"
    );
    let server = started.unwrap();
    server.serves().unwrap_err();
    let back = server.save("back", replace(META, &signed_for(14)));
    let said = back.unwrap_err().to_string();
    let step = "Change the algorithm and split_keys alone";
    assert!(said.contains(step), "{said}");
    server.save("step", replace(META, &table(DENIAL))).unwrap();
    assert!(server.serves().unwrap() > serial);
}

/// A write that is on the disk though it gave an error, and one that is not: the name is held in the
/// process after each.
/// Break: an error of the write lets the name go.
#[test]
fn a_hold_with_an_error_of_its_write_stands() {
    let faults = [
        state::SerialWitness::fail_next_write,
        state::SerialWitness::fail_next_write_after_commit,
    ];
    for (at_store, fault) in faults.into_iter().enumerate() {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        ByHand::OtherKey.make(&disk);
        server.store(fault);
        let signing = server.manager.zones().signing();
        signing.hold_at_start(at(20)).unwrap();
        assert_eq!(holds(&disk).len(), at_store);
        let held = server.manager.witness_lock().as_ref().unwrap().protected();
        assert!(
            held.is_held(&dns_proto::Name::from_text(APEX).unwrap()),
            "{at_store}"
        );
    }
}

/// Random changes by hand, each with a start after it, with a pointer and with none. The name never
/// gets an answer that is not signed, or one that another key file signed, and a held name never
/// answers again.
/// Breaks: a start after the first one looks at nothing. A hold ends where the files come back.
#[test]
fn no_order_of_changes_by_hand_gives_an_unsigned_answer() {
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let (disk, serial) = Disk::signed();
        let own = disk.keys.octets(&id()).unwrap();
        let mut steps = Vec::new();
        let mut is_held = false;
        for step in 0..5 {
            // The files and the key file as they were, or a change of them.
            let root = disk.dir.path().join("config/zones/example-test");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("zone.toml"), signed_for(14)).unwrap();
            std::fs::write(root.join("records.zone"), records_at(APEX, 1, 5)).unwrap();
            disk.keys.put(&id(), &own);
            let (change, _) = CHANGES[usize::try_from(draw(12)).unwrap()];
            change.make(&disk);
            steps.push(change);
            without_the_pointer(&disk);
            let wall = T0 + 60 * step;
            let server = disk.start(wall);
            let signed = server.live.snapshot().zones.clone();
            let signed = signed.iter().find(|zone| *zone.id() == id()).cloned();
            let says = answers(&server.live, APEX);
            if says == "serves" {
                let signed = signed.unwrap();
                assert!(signed.signed().is_some(), "{seed}, {steps:?}");
                assert_eq!(
                    signed.served_soa().serial.value(),
                    serial,
                    "{seed}, {steps:?}"
                );
            }
            let now_held = is_shut(&says);
            assert!(now_held || !is_held, "{seed}, {steps:?}: {says}");
            assert_eq!(now_held, !holds(&disk).is_empty(), "{seed}, {steps:?}");
            is_held = now_held;
        }
    }
}
