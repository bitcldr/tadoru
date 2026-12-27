//! A change that gives the key file of before its retired name, cut between its steps.

use std::collections::BTreeMap;

use super::*;
use crate::MachineRefusal;
use crate::command::signing::key_swap::tests::{Disk, Fail, KEYS, NEXT, RETIRED};

/// What a test makes of the target of `example.test`.
type Shape = fn(&mut SigningTarget);

const OLD: KeyFileId = KeyFileId::from_octets(FROM);
const NEW: KeyFileId = KeyFileId::from_octets(TO);

fn names(names: &[(&str, KeyFileId)]) -> BTreeMap<String, KeyFileId> {
    Disk::of(names).names()
}

/// The target of `example.test` retires the file of before.
fn retires(target: &mut SigningTarget) {
    target.retired_name = Some(String::from(RETIRED));
}

/// The same for a zone that is held: its row stays, and it has no version. It names its source, as each
/// change of a held zone does.
fn stays_and_retires(target: &mut SigningTarget) {
    retires(target);
    target.row = TargetRow::Stays;
    target.fact = SignedFact::Keep;
}

/// What makes an input of the change wrong.
type Break = fn(&Left);

fn no_version(left: &Left) {
    std::fs::remove_file(left.next()).unwrap();
}

/// The files of `lab.test` in the revision.
fn other_zone(left: &Left) {
    let file = left.generation(left.revision);
    std::fs::write(file.join("zones/lab-test/records.zone"), "").unwrap();
}

/// The records of `lab.test` that the decision names.
fn source(left: &Left) {
    left.sql("UPDATE signing_targets SET source = zeroblob(32) WHERE row = 'unsigned'");
}

impl Left {
    /// A crash after a decision whose target of `example.test` has the form of `shape`.
    fn swapping(shape: Shape) -> Self {
        let left = Self::staged(|_| {});
        left.decide_shaped(FROM, TO, shape);
        left
    }

    fn start_on(&self, disk: &Disk) -> ConfigManager {
        let disk = disk.clone();
        self.start_over(move || Box::new(disk.clone()), || {})
            .unwrap()
    }
}

/// A start ends the change from each state that a cut of its two renames leaves, and both key files
/// are there at the end. Break: a missing `keys.toml` is a conflict beside its retired file.
#[test]
fn a_start_ends_a_change_that_retires_a_key_from_each_cut() {
    for state in [
        &[(KEYS, OLD), (NEXT, NEW)][..],
        &[(RETIRED, OLD), (NEXT, NEW)],
        &[(RETIRED, OLD), (KEYS, NEW)],
    ] {
        let left = Left::swapping(retires);
        let disk = Disk::of(state);
        let manager = left.start_on(&disk);
        left.is_made(&manager, &format!("{state:?}"));
        assert_eq!(disk.names(), names(&[(RETIRED, OLD), (KEYS, NEW)]));
    }
}

/// A step with no known end moves no row and no pointer. Break: the row moves with no key file in
/// place.
#[test]
fn a_swap_with_no_known_end_waits() {
    for call in ["retire", "commit"] {
        for how in [Fail::Before, Fail::After] {
            let left = Left::swapping(retires);
            let disk = Disk::of(&[(KEYS, OLD), (NEXT, NEW)]);
            disk.fail(&[(call, how)]);
            let manager = left.start_on(&disk);
            if (call, how) == ("commit", Fail::After) {
                // The second try of the start found the new file in its place.
                drop(manager);
            } else {
                assert_eq!(left.serial("lab.test"), 1, "{call}");
                assert_eq!(ledger(&manager), (CommandState::Staged, None), "{call}");
                assert_eq!(held(&manager), [(command(), State::Walking)], "{call}");
                drop(manager);
            }
            disk.fail(&[]);
            let manager = left.start_on(&disk);
            left.is_made(&manager, call);
            assert_eq!(disk.names(), names(&[(RETIRED, OLD), (KEYS, NEW)]));
        }
    }
}

/// Where another input is wrong after the old key file moved, that file has its name again before
/// the change fails, so the zone keeps its key. Where that does not work, the change stays open.
/// Breaks: the change fails with no key file in place; a put back that failed ends the change.
#[test]
fn a_change_that_fails_puts_the_old_key_back() {
    let shapes: [(Shape, &[Break]); 2] = [
        (retires, &[no_version, other_zone, source]),
        (stays_and_retires, &[other_zone, source]),
    ];
    for (shape, breaks) in shapes {
        for wrong in breaks {
            for how in [Fail::Before, Fail::After] {
                let left = Left::swapping(shape);
                wrong(&left);
                let disk = Disk::of(&[(RETIRED, OLD), (NEXT, NEW)]);
                disk.fail(&[("put back", how)]);
                let manager = left.start_on(&disk);
                if how == Fail::Before {
                    assert_eq!(ledger(&manager), (CommandState::Staged, None));
                    assert_eq!(held(&manager), [(command(), State::Walking)]);
                }
                drop(manager);
                disk.fail(&[]);
                let manager = left.start_on(&disk);
                left.is_failed(&manager, "put back");
                assert!(!disk.is_unsynced());
                assert_eq!(disk.names(), names(&[(KEYS, OLD), (NEXT, NEW)]));
            }
        }
    }
}

/// A put back whose sync failed is synced before the change fails, else a power cut takes the name
/// away from the old key file and no decision is left to give it back. While that sync fails, the
/// change stays open. Break: the walk takes the file at `keys.toml` with no sync.
#[test]
fn a_key_file_that_is_back_is_synced_before_the_change_fails() {
    for shape in [retires as Shape, stays_and_retires] {
        let left = Left::swapping(shape);
        other_zone(&left);
        let disk = Disk::of(&[(RETIRED, OLD), (NEXT, NEW)]);
        disk.fail(&[("put back", Fail::After), ("confirm", Fail::Before)]);
        for start in ["the put back", "the walk after it"] {
            let manager = left.start_on(&disk);
            assert!(disk.is_unsynced(), "{start}");
            left.is_open(&manager, left.before, start);
            assert_eq!(disk.names(), names(&[(KEYS, OLD), (NEXT, NEW)]));
        }
        disk.fail(&[]);
        let manager = left.start_on(&disk);
        left.is_failed(&manager, "a sync that works");
        assert!(!disk.is_unsynced());
    }
}

/// A retired file that was not proven can be the only copy of the old key, so the words say why it
/// was not proven and to keep it, before any copy. With no retired name there, or where the prepared
/// file alone is gone, they name that. Breaks: the words say that the retired file is not the one of
/// before; they send to a copy first; they do not name the prepared file.
#[test]
fn the_words_of_a_missing_key_file_say_what_is_known() {
    use tadoru_core::SecretFault;
    let not_proven = [
        "keys.retired-1.toml was not proven to be the key file of before: ",
        "Do not delete keys.retired-1.toml. Stop the server, correct what the reason names, and \
         rename keys.retired-1.toml to keys.toml if it is that file. Only if it is not, put \
         keys.toml back from a copy",
    ];
    let linked = KeyFileFault::Linked;
    let mode = KeyFileFault::Refused(SecretFault::WrongMode);
    let third = KeyFileId::from_octets([3; 32]);
    let half = [(RETIRED, OLD), (NEXT, NEW)];
    type Case<'a> = (
        &'a [(&'a str, KeyFileId)],
        Option<KeyFileFault>,
        Vec<String>,
    );
    let said = |reason: String| {
        let mut said = not_proven.map(String::from).to_vec();
        said.push(reason);
        said
    };
    let cases: [Case<'_>; 5] = [
        (&half, Some(linked), said(linked.to_string())),
        (&half, Some(mode), said(mode.to_string())),
        (
            &[(RETIRED, third), (NEXT, NEW)],
            None,
            said(String::from("it does not have the octets")),
        ),
        (
            &[(NEXT, NEW)],
            None,
            vec![String::from("keys.retired-1.toml is not there. Stop the")],
        ),
        (
            &[(KEYS, OLD)],
            None,
            vec![String::from(
                "keys.toml.next is missing. keys.toml is the key file of before and stays, so make \
                 the change again",
            )],
        ),
    ];
    for (state, fault, words) in cases {
        let left = Left::swapping(retires);
        let disk = Disk::of(state);
        if let Some(fault) = fault {
            disk.fault(RETIRED, fault);
        }
        let manager = left.start_on(&disk);
        left.is_failed(&manager, "a key file that is gone");
        let problem = ledger(&manager).1.unwrap();
        for words in words {
            assert!(problem.contains(&words), "{problem}");
        }
        assert!(!problem.contains("is not the one of before"), "{problem}");
        assert_eq!(disk.names(), names(state));
    }
}

/// After the pointer, a held zone whose new key file a person took away fails alone. The change
/// ends, the next one goes through, and the hold and each file stay. The words name the file and a
/// way out. The same for a first key file. Breaks: the target stays owed; the hold goes with it.
#[test]
fn a_held_zone_whose_new_key_is_gone_fails_alone() {
    let first: Shape = |target| {
        stays_and_retires(target);
        target.key_before = None;
        target.retired_name = None;
    };
    type Files = &'static [(&'static str, KeyFileId)];
    let cases: [(Shape, Files, &str); 2] = [
        (
            stays_and_retires,
            &[(RETIRED, OLD)],
            "rename keys.retired-1.toml to keys.toml",
        ),
        (
            first,
            &[],
            "the zone has no key file. If the zone had a key file, stop",
        ),
    ];
    for (shape, state, words) in cases {
        let left = Left::staged(|_| {});
        let hold = NewHold {
            apex: wire("example.test"),
            word: HoldWord::Node,
        };
        let basis = Left::basis(left.before);
        left.store()
            .hold(&[hold], HoldCause::KeyFile, &basis, at(10))
            .unwrap();
        left.decide_shaped(FROM, TO, shape);
        left.point();
        let disk = Disk::of(state);
        for start in 1..=2 {
            let manager = left.start_on(&disk);
            let (state_of, problem) = ledger(&manager);
            assert_eq!(state_of, CommandState::Activated, "{start}");
            let problem = problem.unwrap();
            assert!(problem.contains(words), "{problem}");
            left.is_over(&manager, "a new key that is gone");
            assert_eq!(left.holds(), [wire("example.test")], "{start}");
            assert_eq!(disk.names(), names(state));
            if start == 2 {
                let edit = replaced(records_at("lab.test", 7, 9));
                let other = crate::command::tests::command("other", edit);
                manager.submit(other, at(30)).unwrap();
                assert_eq!(left.serial("lab.test"), 7);
            }
        }
    }
}

/// The same where the listeners refuse the new set, and where a signed zone fails alone after the
/// pointer. A new key file that came into place stays, and the problem of the change names it.
/// Breaks: one of the two ways out leaves the old key at its retired name; the problem is silent.
#[test]
fn each_other_way_out_puts_the_old_key_back_too() {
    struct NoPort;
    impl crate::command::Preflight for NoPort {
        fn preflight(&self, _: &Snapshot) -> Result<(), MachineRefusal> {
            Err(MachineRefusal::Node(String::from("no port, for a test")))
        }
    }
    let moved = [(RETIRED, OLD), (NEXT, NEW)];
    let back = [(KEYS, OLD), (NEXT, NEW)];
    let placed = [(RETIRED, OLD), (KEYS, NEW)];
    for (state, ends, is_placed) in [(moved, back, false), (placed, placed, true)] {
        let left = Left::swapping(retires);
        let disk = Disk::of(&state);
        let open = disk.clone();
        let manager = ConfigManager::open(&roots_of(&left.dir))
            .unwrap()
            .with_live(Arc::new(Live::starting()))
            .with_preflight(Box::new(NoPort));
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(open.clone())));
        manager.witness().open_witness(at(20)).unwrap();
        manager.recover(at(20)).unwrap();
        left.is_failed(&manager, "no port");
        let says = ledger(&manager).1.unwrap();
        assert!(says.contains("no port"), "{says}");
        let names_it = says.contains("new key file is in place") && says.contains("example-test");
        assert_eq!(names_it, is_placed, "{says}");
        assert_eq!(disk.names(), names(&ends));
    }

    let left = Left::swapping(retires);
    left.point();
    std::fs::remove_file(left.next()).unwrap();
    let disk = Disk::of(&moved);
    let manager = left.start_on(&disk);
    let (state, problem) = ledger(&manager);
    assert_eq!(state, CommandState::Activated);
    assert!(problem.unwrap().contains("example-test"));
    left.is_over(&manager, "after the pointer");
    assert_eq!(disk.names(), names(&[(KEYS, OLD), (NEXT, NEW)]));
}

/// A wrong input that stands before the first rename moves no key file, also where it is one of
/// another zone. Break: a key file moves before each input is proven.
#[test]
fn a_wrong_input_moves_no_key_file() {
    for wrong in [no_version as Break, other_zone, source] {
        let left = Left::swapping(retires);
        wrong(&left);
        let state = [(KEYS, OLD), (NEXT, NEW)];
        let disk = Disk::of(&state);
        let manager = left.start_on(&disk);
        left.is_failed(&manager, "a wrong input");
        assert_eq!(disk.calls(), [""; 0]);
        assert_eq!(disk.names(), names(&state));
    }
}

/// A state that no cut of this change leaves ends the change and keeps every file. Breaks: a lost
/// prepared file moves the old key; the swap waits for ever.
#[test]
fn a_state_of_no_cut_fails_and_keeps_every_file() {
    let third = KeyFileId::from_octets([8; 32]);
    for shape in [retires as Shape, stays_and_retires] {
        for state in [
            &[(KEYS, OLD)][..],
            &[(KEYS, OLD), (NEXT, third)],
            &[(KEYS, OLD), (RETIRED, OLD), (NEXT, NEW)],
            &[(RETIRED, OLD)],
            &[(RETIRED, OLD), (NEXT, third)],
            &[(RETIRED, third), (NEXT, NEW)],
        ] {
            let left = Left::swapping(shape);
            let disk = Disk::of(state);
            let manager = left.start_on(&disk);
            assert_eq!(ledger(&manager).0, CommandState::Failed, "{state:?}");
            left.is_over(&manager, &format!("{state:?}"));
            assert_eq!(disk.calls(), [""; 0], "{state:?}");
            assert_eq!(disk.names(), names(state));
        }
    }
}

/// A held zone that gets another key file has the same two renames, and its row stays. Break: the
/// key files of a target whose row stays are not looked at.
#[test]
fn a_zone_whose_row_stays_gets_its_key_file() {
    let left = Left::swapping(stays_and_retires);
    let served = left.serial("example.test");
    let disk = Disk::of(&[(KEYS, OLD), (NEXT, NEW)]);
    let manager = left.start_on(&disk);
    let current = manager.generations.current().unwrap();
    assert_eq!(current, Some(left.revision));
    assert_eq!(ledger(&manager), (CommandState::Activated, None));
    assert_eq!(left.serial("example.test"), served);
    left.is_over(&manager, "a row that stays");
    assert_eq!(disk.names(), names(&[(RETIRED, OLD), (KEYS, NEW)]));
}
