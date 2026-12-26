//! What a start does with a change of signed zones where one thing is wrong or does not read: which
//! of the two it is, what goes first, and what stays.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use tadoru_core::SecretFault;

use super::*;
use crate::command::journal::updates::tests as updates;
use crate::command::signing::key_look::tests::COMMITS;

/// The new key file waits for its rename, which works.
fn waits_and_goes() -> Answers {
    let mut files = answers(
        Ok(Some(KeyFileId::from_octets(FROM))),
        Ok(Some(KeyFileId::from_octets(TO))),
    );
    files.commit = KeyCommit::Written;
    files
}

/// No write can prove the store.
const NO_PROOF: &str = "CREATE TRIGGER no_proof BEFORE UPDATE ON witness
     BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END";

fn commits() -> u32 {
    COMMITS.with(std::cell::Cell::take)
}

/// The old key file is in place, and the new one waits for a rename that nobody makes.
fn waits() -> Answers {
    answers(
        Ok(Some(KeyFileId::from_octets(FROM))),
        Ok(Some(KeyFileId::from_octets(TO))),
    )
}

impl Left {
    /// `apex` is served signed with the old key file.
    fn serves_signed(&self, apex: &str) {
        let hex = |octets: &[u8]| -> String { octets.iter().map(|o| format!("{o:02x}")).collect() };
        self.sql(&format!(
            "INSERT INTO served_signed (apex, name, since, key)
             VALUES (x'{}', '{apex}.', 1, x'{}')",
            hex(&wire(apex)),
            hex(&FROM),
        ));
    }

    /// The key file that the store names for `example.test`.
    fn key(&self) -> Option<[u8; 32]> {
        let signed = self.store().read_all().unwrap().signing.served_signed;
        let own = signed.iter().find(|row| row.apex == wire("example.test"));
        own.unwrap().key
    }

    /// The names that the store holds.
    pub(super) fn holds(&self) -> Vec<Vec<u8>> {
        let holds = self.store().read_all().unwrap().signing.holds;
        holds.into_iter().map(|hold| hold.apex).collect()
    }

    /// The change is open, and nothing of it moved past `at`.
    pub(super) fn is_open(&self, manager: &ConfigManager, at: Revision, case: &str) {
        assert_eq!(ledger(manager), (CommandState::Staged, None), "{case}");
        assert_eq!(manager.generations.current().unwrap(), Some(at), "{case}");
        assert_eq!(held(manager), [(command(), State::Walking)], "{case}");
    }

    /// The change runs without `example.test`, whose version failed alone.
    fn is_made_without_example(&self, manager: &ConfigManager, case: &str) -> String {
        let (state, problem) = ledger(manager);
        assert_eq!(state, CommandState::Activated, "{case}");
        let current = manager.generations.current().unwrap();
        assert_eq!(current, Some(self.revision), "{case}");
        assert_eq!(self.serial("lab.test"), 5, "{case}");
        self.is_over(manager, case);
        problem.unwrap()
    }

    /// Write a decision of `kind` about `other.test`, which no other decision names.
    fn decide_other(&self, kind: DecisionKind) -> CommandId {
        let open = CommandId::new("another").unwrap();
        let new = || NewRow {
            serial: Serial::new(1),
            digest: [9; 32],
            digest_version: self.row("lab.test").digest_version,
            expire: 3_600,
        };
        let (row, fact) = match kind {
            DecisionKind::Leave => (TargetRow::Stays, SignedFact::End),
            _ => (TargetRow::Signed(new()), SignedFact::Set),
        };
        let leaves = fact == SignedFact::End;
        let target = SigningTarget {
            apex: wire("other.test"),
            zone_id: String::from("other-test"),
            base: None,
            row,
            fact,
            ends_hold: None,
            source: (!leaves).then_some([1; 32]),
            key_before: leaves.then_some([2; 32]),
            key_after: (!leaves).then_some([2; 32]),
            frames: None,
            permission: leaves.then_some(state::Permission::Override([3; 16])),
            retired_name: leaves.then(|| String::from("keys.retired-1.toml")),
        };
        let new = NewDecision {
            command: open.clone(),
            kind,
            targets: vec![target],
        };
        let basis = Self::basis(self.before);
        self.store().decide(&new, &basis, at(12)).unwrap();
        open
    }

    fn journal(&self, id: &str) -> PathBuf {
        let zones = state_root(&self.dir).join(crate::ZONES_DIR);
        zones.join(id).join(zone_store::journal::FILE)
    }

    /// Put a journal that does not read at the place of the one of the zone `id`.
    fn damage(&self, id: &str) {
        let journal = self.journal(id);
        std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
        std::fs::write(journal, [0xff; 200]).unwrap();
    }
}

/// A decision that a power cut can still take back moves no key file and no row. Break: the walk
/// goes on from what it read, with no write that proves it.
#[test]
fn no_key_file_moves_before_the_decision_is_proven() {
    let left = Left::decided();
    commits();
    let manager = left.start_with(waits_and_goes, || left.sql(NO_PROOF));
    assert_eq!(commits(), 0);
    assert_eq!(left.serial("lab.test"), 1);
    left.is_open(&manager, left.before, "no proof");
    drop(manager);
    left.sql("DROP TRIGGER no_proof");
    let manager = left.start(waits_and_goes);
    assert!(commits() > 0);
    left.is_made(&manager, "a store that takes the proof");
}

/// Another key file holds its zone also where another input ends the change, before and after the
/// pointer, and the hold is on the disk before the end. Break: the first conflict skips the look at
/// the key file.
#[test]
fn another_key_file_holds_beside_another_fault() {
    type Break = fn(&Left);
    let no_version: Break = |left| std::fs::remove_file(left.next()).unwrap();
    let cases: [(&str, Break); 4] = [
        ("no version", no_version),
        ("another source", |left| {
            left.sql("UPDATE signing_targets SET source = zeroblob(32) WHERE row = 'signed'");
        }),
        ("another row", |left| {
            left.sql("UPDATE signing_targets SET base_serial = 77 WHERE row = 'signed'");
        }),
        ("a file of the revision", |left| {
            let file = left.generation(left.revision);
            std::fs::write(file.join("zones/lab-test/records.zone"), "").unwrap();
        }),
    ];
    for (case, wrong) in cases {
        let left = Left::decided();
        wrong(&left);
        let manager = left.start(another);
        left.is_failed(&manager, case);
        assert_eq!(left.holds(), [wire("example.test")], "{case}");
    }

    for (case, wrong) in &cases[..3] {
        let left = Left::decided();
        left.point();
        wrong(&left);
        let manager = left.start(another);
        left.is_made_without_example(&manager, case);
        assert_eq!(left.holds(), [wire("example.test")], "{case}");
    }

    let left = Left::decided();
    no_version(&left);
    let manager = left.start_with(another, || {
        left.sql(
            "CREATE TRIGGER no_end BEFORE UPDATE ON signing_targets
             BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END",
        );
    });
    left.is_open(&manager, left.before, "a cut before the end");
    assert_eq!(left.holds(), [wire("example.test")]);
    drop(manager);
    left.sql("DROP TRIGGER no_end");
    let manager = left.start(there);
    left.is_failed(&manager, "after the cut");
    assert_eq!(left.holds(), [wire("example.test")]);
}

/// A key file that did not read beside another fault waits, because the change would end with no
/// look at the keys. Break: the other fault ends the change at once.
#[test]
fn an_unread_key_file_keeps_a_change_with_another_fault_open() {
    let left = Left::decided();
    std::fs::remove_file(left.next()).unwrap();
    let manager = left.start(|| answers(Err(disk_fault()), Ok(None)));
    left.is_open(&manager, left.before, "no look at the keys");
}

/// A hold that is on the disk and not in what this process holds publishes nothing: the start
/// refuses. The next start reads it and goes on. Break: the start logs the read and serves on.
#[test]
fn a_hold_that_did_not_read_back_stops_the_start() {
    let left = Left::decided();
    let refused = left.try_start(another, || {
        // The row that the trigger adds is of no name, so each later read of the store fails.
        left.sql(
            "CREATE TRIGGER no_read AFTER INSERT ON signing_holds
             BEGIN INSERT INTO signing_waits
                 VALUES (x'ff', 'x', 'ds', NULL, NULL, NULL, 0, 0, zeroblob(16), 0); END",
        );
    });
    let words = refused.err().expect("the start refuses").to_string();
    assert!(
        words.contains("reading the serial witness again") && words.contains("Nothing is served"),
        "{words}"
    );
    left.sql("DROP TRIGGER no_read; DELETE FROM signing_waits");
    assert_eq!(left.holds(), [wire("example.test")]);
    let manager = left.start(another);
    left.is_failed(&manager, "a store that reads");
}

/// Damage of a journal ends the change, and a journal that the disk did not give does not, for the
/// same decision. Breaks: both wait; both end it.
#[test]
fn a_damaged_journal_ends_the_change_and_an_unread_one_does_not() {
    let left = Left::staged(|manager| {
        let update = updates::command("u1", updates::add("a", 1));
        manager.zones().submit_update(update, at(5)).unwrap();
    });
    left.decide();
    let journal = left.journal("example-test");
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&journal, mode).unwrap();
    };
    mode(0o000);
    if std::fs::File::open(&journal).is_ok() {
        // A user that no mode stops can not make the fault.
        return;
    }
    let manager = left.start(there);
    left.is_open(&manager, left.before, "a journal that does not open");
    drop(manager);
    mode(0o600);
    let mut octets = std::fs::read(&journal).unwrap();
    let last = octets.len() - 40;
    octets[last] ^= 1;
    std::fs::write(&journal, octets).unwrap();
    let manager = left.start(there);
    left.is_failed(&manager, "a damaged frame");
    let problem = ledger(&manager).1.unwrap();
    assert!(problem.contains("its journal is damaged"), "{problem}");
}

/// After the pointer, a signed zone with a damaged journal fails alone, and one that is not signed
/// stays owed. Break: the signed one waits for ever.
#[test]
fn a_damaged_journal_after_the_pointer_fails_a_signed_zone_alone() {
    let left = Left::decided();
    left.point();
    left.damage("example-test");
    let manager = left.start(there);
    let problem = left.is_made_without_example(&manager, "signed");
    assert!(problem.contains("its journal is damaged"), "{problem}");

    let left = Left::decided();
    left.point();
    left.damage("lab-test");
    let manager = left.start(there);
    left.is_open(&manager, left.revision, "not signed");
    assert_eq!(left.serial("lab.test"), 1);
}

/// A change that adds nothing to the journal of a zone is bound to the end that its revision
/// records. A torn append after it goes, and the zone is signed over its updates. A whole
/// transaction after it, or no journal, is another source: nobody takes it back. Breaks: the short
/// frame stays; the end is not compared; the files are read where the journal is gone.
#[test]
fn a_change_is_bound_to_the_end_of_a_journal_that_it_leaves() {
    let decided = || {
        let left = Left::staged(|manager| {
            let update = updates::command("u1", updates::add("a", 1));
            manager.zones().submit_update(update, at(5)).unwrap();
        });
        left.decide();
        let whole = std::fs::read(left.journal("example-test")).unwrap();
        (left, whole)
    };
    let another = |octets: &[u8]| {
        let reading = zone::journal::outline(octets).unwrap();
        let (next, serial) = (reading.sequence() + 1, reading.frames[0].serial_after);
        let mut octets = octets.to_vec();
        let freeze = zone::journal::Transaction::freeze(next, serial, 78, [8; 16]);
        freeze.write(&mut octets).unwrap();
        octets
    };
    for moved in [false, true] {
        let (left, whole) = decided();
        let more = another(&whole);
        std::fs::write(left.journal("example-test"), &more[..more.len() - 3]).unwrap();
        if moved {
            left.point();
        }
        let manager = left.start(there);
        left.is_made(&manager, "a torn append");
        let now = std::fs::read(left.journal("example-test")).unwrap();
        assert_eq!(now, whole, "moved: {moved}");

        for is_there in [true, false] {
            let case = format!("moved: {moved}, there: {is_there}");
            let (left, whole) = decided();
            let journal = left.journal("example-test");
            match is_there {
                true => std::fs::write(&journal, another(&whole)).unwrap(),
                false => std::fs::remove_file(&journal).unwrap(),
            }
            if moved {
                left.point();
            }
            let stands = std::fs::read(&journal).ok();
            let manager = left.start(there);
            match moved {
                true => drop(left.is_made_without_example(&manager, &case)),
                false => left.is_failed(&manager, &case),
            }
            assert_eq!(std::fs::read(&journal).ok(), stands, "{case}");
        }
    }
}

/// A start with no memory for the journal of a zone keeps the change open on both sides of the
/// pointer, and the next start ends it. Break: the journal counts as damaged.
#[test]
fn a_journal_with_no_room_in_memory_keeps_the_change_open() {
    use crate::command::journal::hooks::updates::NO_ROOM_FOR;
    for moved in [false, true] {
        let left = Left::decided();
        let mut stands = left.before;
        if moved {
            left.point();
            stands = left.revision;
        }
        let journal = PathBuf::from("example-test").join(zone_store::journal::FILE);
        NO_ROOM_FOR.with(|room| room.replace(Some(journal)));
        let manager = left.start(there);
        NO_ROOM_FOR.with(|room| room.replace(None));
        left.is_open(&manager, stands, "no room");
        drop(manager);
        let manager = left.start(there);
        left.is_made(&manager, "room again");
    }
}

/// An open change that this build does not carry out stands beside one that it does. It holds each
/// writer, takes no place of a walk, and stays as it is. Breaks: it takes the place of the walk; it
/// holds nobody.
#[test]
fn a_change_of_another_kind_stays_beside_an_open_generation() {
    for kind in [DecisionKind::Keys, DecisionKind::Leave] {
        let left = Left::decided();
        let other = left.decide_other(kind);
        let manager = left.start(|| answers(Err(disk_fault()), Ok(None)));
        let mut states = held(&manager);
        states.sort_by(|a, b| a.0.cmp(&b.0));
        let both = [
            (other.clone(), State::OtherKind),
            (command(), State::Walking),
        ];
        assert_eq!(states, both, "{kind:?}");
        drop(manager);

        let manager = left.start(there);
        assert_eq!(ledger(&manager), (CommandState::Activated, None));
        assert_eq!(held(&manager), [(other.clone(), State::OtherKind)]);
        let open = left.store().decision(&other).unwrap().unwrap();
        assert_eq!(open.head.end, None, "{kind:?}");
        let edit = replaced(records_at("lab.test", 7, 9));
        let edit = crate::command::tests::command("later", edit);
        let refused = manager.submit(edit, at(30)).unwrap_err();
        assert!(
            matches!(&refused, CommandError::NotSettled { command } if *command == other),
            "{kind:?}: {refused:?}"
        );
    }
}

/// A staged revision that waits for another change is not pruned, however many newer ones are
/// there. The control: an older directory that no row names goes. Break: the prune asks the
/// decisions alone, and this one names no revision.
#[test]
fn a_prune_keeps_a_revision_that_waits_for_another_change() {
    let left = Left::staged(|_| {});
    left.decide_other(DecisionKind::Keys);
    let unnamed = left.revision.value() + 1;
    for revision in (unnamed..).take(crate::generation::KEEP + 5) {
        std::fs::create_dir(left.generation(Revision::new(revision))).unwrap();
    }
    let manager = left.start(there);
    assert_eq!(ledger(&manager), (CommandState::Staged, None));
    assert!(left.generation(left.revision).is_dir());
    assert!(!left.generation(Revision::new(unnamed)).exists());
}

/// The record in the row of the change has to be the one of its revision. Here it is the one of the
/// revision before, which is whole too. Break: the record is taken with no look at its number.
#[test]
fn a_record_of_another_revision_is_none() {
    let left = Left::decided();
    left.sql(&format!(
        "UPDATE commands SET generation =
             (SELECT generation FROM commands WHERE revision = {}) WHERE id = '{COMMAND}'",
        left.before
    ));
    let manager = left.start(there);
    left.is_failed(&manager, "a record of the revision before");
    let problem = ledger(&manager).1.unwrap();
    assert!(problem.contains("has no record of revision"), "{problem}");
}

/// Something that no server writes at the name of a version is not the version, so the change ends
/// before the pointer, and the zone fails alone after it. A version at the other name still counts.
/// Break: it counts as a read that failed, and the change waits for ever.
#[test]
fn a_link_a_directory_or_a_pipe_is_not_the_version() {
    type Put = fn(&Path);
    let kinds: [(&str, Put); 3] = [
        ("a link", |path| symlink("nowhere", path).unwrap()),
        ("a directory", |path| std::fs::create_dir(path).unwrap()),
        ("a pipe", |path| {
            let made = std::process::Command::new("mkfifo").arg(path).status();
            assert!(made.unwrap().success());
        }),
    ];
    for (kind, put) in kinds {
        for name in ["signed.next", "signed.zone"] {
            let case = format!("{kind} at {name}");
            let left = Left::decided();
            std::fs::remove_file(left.next()).unwrap();
            put(&left.next().with_file_name(name));
            let manager = left.start(there);
            assert_eq!(ledger(&manager).0, CommandState::Failed, "{case}");
            left.is_over(&manager, &case);

            let left = Left::decided();
            left.point();
            std::fs::remove_file(left.next()).unwrap();
            put(&left.next().with_file_name(name));
            let manager = left.start(there);
            left.is_made_without_example(&manager, &case);
        }
        let left = Left::decided();
        let committed = left.next().with_file_name("signed.zone");
        std::fs::rename(left.next(), committed).unwrap();
        put(&left.next());
        let manager = left.start(there);
        left.is_made(&manager, kind);
    }
}

/// A key directory that is refused says nothing of the key file behind it, so the change waits, with
/// no hold, and the next start with a good directory ends it. Break: it ends the change.
#[test]
fn a_refused_key_directory_keeps_the_change_open() {
    let faults: [Keys; 4] = [
        || refused(SecretFault::DirectoryLink),
        || refused(SecretFault::DirectoryNotADirectory),
        || refused(SecretFault::DirectoryWrongOwner),
        || refused(SecretFault::DirectoryWrongMode),
    ];
    fn refused(fault: SecretFault) -> Answers {
        answers(Err(KeyFileFault::Refused(fault)), Ok(None))
    }
    for (at, keys) in faults.into_iter().enumerate() {
        for moved in [false, true] {
            let case = format!("fault {at}, pointer moved: {moved}");
            let left = Left::decided();
            if moved {
                left.point();
            }
            let stands = if moved { left.revision } else { left.before };
            let manager = left.start(keys);
            left.is_open(&manager, stands, &case);
            assert!(left.holds().is_empty(), "{case}");
            drop(manager);
            let manager = left.start(there);
            left.is_made(&manager, &case);
        }
    }
}

/// The end of a change that a restore ended deletes its revision only where the ledger of now does
/// not give that number to another command, and does not say that it ran. Break: each change that
/// did not end applied loses the directory of its number.
#[test]
fn the_end_of_a_void_change_keeps_a_revision_of_another_history() {
    let cases = [
        (
            "of another command",
            "DELETE FROM command_values;
             UPDATE commands SET id = 'other', state = 'activated' WHERE id = 'signs'",
            true,
        ),
        (
            "its own, which ran",
            "UPDATE commands SET state = 'activated' WHERE id = 'signs'",
            true,
        ),
        (
            "of nobody",
            "DELETE FROM commands WHERE id = 'signs'",
            false,
        ),
    ];
    for (case, ledger, stays) in cases {
        let left = Left::decided();
        left.sql(
            "UPDATE signing_targets SET state = 'failed', problem = 'a restore';
             UPDATE signing_decisions SET result = 'void', problem = 'a restore', ended_at = 1",
        );
        left.sql(ledger);
        let row = |manager: &ConfigManager| manager.control.by_revision(left.revision).unwrap();
        let manager = left.start(there);
        assert_eq!(left.generation(left.revision).is_dir(), stays, "{case}");
        let row = row(&manager).map(|row| row.state);
        assert_eq!(row, stays.then_some(CommandState::Activated), "{case}");
        left.is_over(&manager, case);
    }
}

/// A zone whose change failed goes on with the key file that is in place, so the next renewal signs
/// it with that one. It is the new one where the rename came first, and also where the row does not
/// move after a rename of this walk. Breaks: the failure keeps the key of before; a rename of this
/// walk counts as the file of before.
#[test]
fn a_zone_that_failed_goes_on_with_the_key_file_in_place() {
    type Fault = fn(&Left);
    let no_version: Fault = |left| std::fs::remove_file(left.next()).unwrap();
    let is_held: Fault = |left| {
        let hold = NewHold {
            apex: wire("example.test"),
            word: HoldWord::Node,
        };
        left.store()
            .hold(
                &[hold],
                HoldCause::KeyFile,
                &Left::basis(left.revision),
                at(12),
            )
            .unwrap();
    };
    let lab_is_signed: Fault = |left| left.serves_signed("lab.test");
    let no_records: Fault = |left| {
        let files = left.generation(left.revision);
        std::fs::write(files.join("zones/lab-test/records.zone"), "").unwrap();
    };
    let cases: [(&str, Fault, Keys, bool, [u8; 32]); 10] = [
        ("no version", no_version, there, false, TO),
        ("no version", no_version, there, true, TO),
        (
            "no version, before the rename",
            no_version,
            waits,
            false,
            FROM,
        ),
        (
            "no version, before the rename",
            no_version,
            waits,
            true,
            FROM,
        ),
        // The fault is not of the zone, whose new file has its place already.
        ("a file of the revision", no_records, there, false, TO),
        ("a file of the revision", no_records, waits, false, FROM),
        ("another key file", |_| {}, another, true, FROM),
        (
            "the other zone is served signed",
            lab_is_signed,
            waits_and_goes,
            false,
            TO,
        ),
        ("a hold after the rename", is_held, there, true, TO),
        (
            "a hold beside the rename",
            is_held,
            waits_and_goes,
            true,
            TO,
        ),
    ];
    for (case, fault, keys, moved, key) in cases {
        let case = format!("{case}, moved: {moved}");
        let left = Left::decided();
        left.serves_signed("example.test");
        if moved {
            left.point();
        }
        fault(&left);
        let manager = left.start(keys);
        match moved {
            true => drop(left.is_made_without_example(&manager, &case)),
            false => left.is_failed(&manager, &case),
        }
        assert_eq!(left.key(), Some(key), "{case}");
    }
}

/// A record whose retired name does not read fails its zone, and the look at the key file comes first
/// all the same: the zone goes on with the file in place, other keys hold it, and a look that failed
/// keeps the change open. Break: the name ends the look.
#[test]
fn a_retired_name_that_does_not_read_ends_no_look_at_the_key_file() {
    let unread: Keys = || answers(Err(disk_fault()), Ok(None));
    /// The key files, and the key and the hold of the zone after its failure, or `None` for a change
    /// that stays open.
    type Case = (&'static str, Keys, Option<([u8; 32], bool)>);
    let cases: [Case; 4] = [
        ("the new file", there, Some((TO, false))),
        ("the old file", waits, Some((FROM, false))),
        ("another file", another, Some((FROM, true))),
        ("a disk that fails", unread, None),
    ];
    for (case, keys, ends) in cases {
        for moved in [false, true] {
            let case = format!("{case}, moved: {moved}");
            let left = Left::staged(|_| {});
            left.decide_shaped(FROM, TO, |target| {
                target.retired_name = Some(String::from("keys.old.toml"));
            });
            left.serves_signed("example.test");
            if moved {
                left.point();
            }
            commits();
            let manager = left.start(keys);
            assert_eq!(commits(), 0, "{case}");
            let Some((key, holds)) = ends else {
                let at = if moved { left.revision } else { left.before };
                left.is_open(&manager, at, &case);
                assert_eq!(left.key(), Some(FROM), "{case}");
                continue;
            };
            match moved {
                true => drop(left.is_made_without_example(&manager, &case)),
                false => left.is_failed(&manager, &case),
            }
            assert_eq!(left.key(), Some(key), "{case}");
            assert_eq!(!left.holds().is_empty(), holds, "{case}");
        }
    }
}

/// A record that names no zone keeps the change open, because nobody can say which key file is in
/// place. Break: it fails the zone with the old file.
#[test]
fn a_record_that_names_no_zone_keeps_the_change_open() {
    for moved in [false, true] {
        let left = Left::staged(|_| {});
        left.decide_shaped(FROM, TO, |target| {
            target.zone_id = String::from("No Zone");
        });
        left.serves_signed("example.test");
        if moved {
            left.point();
        }
        let manager = left.start(there);
        let at = if moved { left.revision } else { left.before };
        left.is_open(&manager, at, &format!("moved: {moved}"));
        assert_eq!(left.key(), Some(FROM), "moved: {moved}");
    }
}
