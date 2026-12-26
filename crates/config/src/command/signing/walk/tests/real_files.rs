//! The prepared key files of an ended change and of a start, over real files.

use signer::KeyFileError;

use super::*;
use crate::command::KeyFileFault;
use crate::command::signing::key_swap::tests::RETIRED;
use crate::command::witness::restore_keys::tests::{Files, id, key};

/// A decided change over real key files, with the served names `example.test`, whose row has no key,
/// and `other.test`, which has a stray prepared file beside its served key.
struct Real {
    left: Left,
    files: Files,
    from: Vec<u8>,
    to: Vec<u8>,
}

impl Real {
    fn new() -> Self {
        let [(from, from_id), (to, to_id)] = [(); 2].map(|()| key("example.test"));
        let (other, other_id) = key("other.test");
        let left = Left::staged(|_| {});
        left.decide_with(*from_id.octets(), *to_id.octets());
        for (apex, key) in [("example.test", None), ("other.test", Some(other_id))] {
            let connection =
                rusqlite::Connection::open(state_root(&left.dir).join(state::STATE_FILE));
            let row = rusqlite::params![
                wire(apex),
                apex,
                key.as_ref().map(|key| key.octets().as_slice())
            ];
            connection
                .unwrap()
                .execute(
                    "INSERT INTO served_signed (apex, name, since, key) VALUES (?1, ?2, 1, ?3)",
                    row,
                )
                .unwrap();
        }
        let files = Files::new();
        files.put(&id("other-test"), &other);
        std::fs::write(files.next_of(&id("other-test")), &key("other.test").0).unwrap();
        Self {
            left,
            files,
            from,
            to,
        }
    }

    /// `current` in place, and the file of after prepared where `is_prepared` says it.
    fn put(&self, current: &[u8], is_prepared: bool) {
        self.files.put(&id("example-test"), current);
        if is_prepared {
            std::fs::write(self.files.next_of(&id("example-test")), &self.to).unwrap();
        }
    }

    fn start(&self) -> ConfigManager {
        let files = self.files.clone();
        let keys = move || Box::new(files.clone()) as Box<dyn KeyFiles>;
        self.left.start_over(keys, || {}).unwrap()
    }

    /// Whether the prepared file of the changed zone and that of the other one are there.
    fn prepared(&self) -> [bool; 2] {
        ["example-test", "other-test"].map(|zone| self.files.next_of(&id(zone)).exists())
    }
}

/// A start over a decided change with real key files. Where the change fails, its prepared file goes
/// beside the file of before, which the served row does not name. Where the change stays open, the
/// file stays. Where it is made, no prepared file of it is left. The stray file of the other zone goes
/// in each of these starts. Breaks: judge by the served key, or by the file of after alone; the zone
/// of another target; a sweep that takes the file of an open change.
#[test]
fn a_start_judges_the_real_key_files_of_each_end() {
    let real = Real::new();
    real.put(&real.from, true);
    std::fs::remove_file(real.left.next()).unwrap();
    real.left.is_failed(&real.start(), "a version that went");
    assert_eq!(real.prepared(), [false, false]);
    assert_eq!(real.files.octets(&id("example-test")), Some(real.from));

    let real = Real::new();
    real.put(&real.from, true);
    *real.files.fault.lock().unwrap() = Some(("current", disk_fault()));
    assert_eq!(held(&real.start()), [(command(), State::Walking)]);
    assert_eq!(real.prepared(), [true, false]);

    let real = Real::new();
    real.put(&real.to, false);
    let manager = real.start();
    assert_eq!(ledger(&manager), (CommandState::Activated, None));
    real.left.is_over(&manager, "a key in place");
    assert_eq!(real.prepared(), [false, false]);
}

impl Real {
    /// The state of a cut between the two renames, where the store knows that `from` served last.
    fn retired() -> Self {
        let real = Self::new();
        real.put(&real.from, true);
        let from = KeyFileId::read_from(&mut real.from.as_slice()).unwrap();
        let connection =
            rusqlite::Connection::open(state_root(&real.left.dir).join(state::STATE_FILE));
        let row = rusqlite::params![wire("example.test"), from.octets().as_slice()];
        let set = "UPDATE served_signed SET key = ?2 WHERE apex = ?1";
        assert_eq!(connection.unwrap().execute(set, row), Ok(1));
        let keys = real.files.next_of(&id("example-test")).with_extension("");
        std::fs::rename(&keys, keys.with_file_name(RETIRED)).unwrap();
        real
    }
}

/// A change that ended between its two renames leaves the served key file at its retired name. The
/// start gives it its place again before it judges the prepared one, which can go then. The served file
/// of a name whose zone is in no generation keeps its retired name. Breaks: the start does not ask; the
/// prepared files come first; the zone of the directory is not asked.
#[test]
fn a_start_gives_a_served_key_file_its_place_again() {
    let real = Real::retired();
    std::fs::remove_file(real.left.next()).unwrap();
    let other = real.files.next_of(&id("other-test")).with_extension("");
    std::fs::rename(&other, other.with_file_name(RETIRED)).unwrap();
    real.left.is_failed(&real.start(), "between the renames");
    assert_eq!(
        real.files.octets(&id("example-test")),
        Some(real.from.clone())
    );
    assert_eq!(real.prepared(), [false, true]);
    assert!(!other.exists() && other.with_file_name(RETIRED).exists());
}

/// A restore between the two renames ends the change without a walk and holds the name, so a start
/// moves nothing. Its line says that the file is the served one, and gives the command. Break: the hold
/// is not asked.
#[test]
fn a_restore_between_the_renames_leaves_the_move_to_a_person() {
    let real = Real::retired();
    let restore = crate::command::witness::tests::RESTORE;
    real.left.store().restore_signing(&restore, at(5)).unwrap();
    let logs = crate::testing::logged(|| drop(real.start()));
    let line = logs
        .lines()
        .find(|line| line.contains("mv -n secrets/dnssec/example-test/keys.retired-1.toml"))
        .unwrap();
    assert!(line.contains("last served signed"), "{line}");
    assert_eq!(real.files.octets(&id("example-test")), None);
    let retired = real
        .files
        .next_of(&id("example-test"))
        .with_file_name(RETIRED);
    assert_eq!(std::fs::read(retired).unwrap(), real.from);
    assert!(real.prepared()[0]);
    let store = real.left.store().read_all().unwrap().signing;
    assert!(
        store
            .holds
            .iter()
            .any(|hold| hold.apex == wire("example.test"))
    );
}

/// A step of the clean-up that failed keeps the decision, because only that one has the pair of key
/// files. So the retry of the running server and the next start each delete the prepared file. No other
/// generation is taken until then. Break: the decision is forgotten after the fault.
#[test]
fn a_clean_up_that_failed_has_the_pair_at_its_next_try() {
    for step in ["confirm", "discard"] {
        for is_running in [true, false] {
            let real = Real::new();
            real.put(&real.from, true);
            std::fs::remove_file(real.left.next()).unwrap();
            crate::command::signing::guard::tests::hold(&real.left.dir, "example.test");
            // The sweep has no other file to ask for, so it takes no fault.
            std::fs::remove_file(real.files.next_of(&id("other-test"))).unwrap();
            *real.files.fault.lock().unwrap() = Some((step, disk_fault()));
            let manager = real.start();
            assert_eq!(held(&manager), [(command(), State::Result)], "{step}");
            assert!(real.prepared()[0], "{step}");
            let there = real.left.store().decision(&command()).unwrap();
            assert!(there.is_some(), "{step}");
            let manager = match is_running {
                true => {
                    manager.settle_signing(at(20));
                    manager
                }
                false => {
                    drop(manager);
                    real.start()
                }
            };
            real.left.is_failed(&manager, step);
            assert_eq!(real.prepared(), [false, false], "{step}");
            assert_eq!(
                real.files.octets(&id("example-test")),
                Some(real.from.clone())
            );
        }
    }
}

/// Key files that are refused hold no other generation, and the line says what to do where the file of
/// the change then stays. Break: the line has no way out.
#[test]
fn refused_key_files_end_the_clean_up_with_a_way_out() {
    let real = Real::new();
    real.put(&real.from, true);
    let decision = real.left.store().decision(&command()).unwrap().unwrap();
    std::fs::remove_file(real.left.next()).unwrap();
    let refused = KeyFileFault::Refused(tadoru_core::SecretFault::DirectoryWrongMode);
    let manager = crate::command::with_key_files(real.start(), move || Err(refused));
    let applying = manager.hold_applying().unwrap();
    let logs = crate::testing::logged(|| {
        assert!(applying.locked().drop_next_keys(&decision).is_ok());
    });
    assert!(
        logs.contains("move keys.toml.next of that zone out of the state directory"),
        "{logs}"
    );
}

/// The look at one zone of an ended change that fails leaves the next zone its turn. Breaks: end at
/// the first fault; the zone of another target.
#[test]
fn a_look_that_fails_stops_no_other_zone_of_the_change() {
    let real = Real::new();
    real.put(&real.from, true);
    let mut decision = real.left.store().decision(&command()).unwrap().unwrap();
    std::fs::remove_file(real.left.next()).unwrap();
    let signed = decision
        .targets
        .iter()
        .find(|one| one.target.key_after.is_some());
    let mut second = signed.unwrap().clone();
    second.target.apex = wire("other.test");
    second.target.zone_id = Some(String::from("other-test"));
    let served = real.files.current(&id("other-test")).unwrap().unwrap();
    second.target.key_before = Some(*served.octets());
    decision.targets.push(second);
    // The start ends the change, and its sweep takes both files. They come back for the call.
    let manager = real.start();
    real.put(&real.from, true);
    let stray = key("other.test").0;
    std::fs::write(real.files.next_of(&id("other-test")), stray).unwrap();
    let unread = KeyFileFault::Content(KeyFileError::Unread(std::io::ErrorKind::Other));
    *real.files.fault.lock().unwrap() = Some(("read_next", unread));
    let applying = manager.hold_applying().unwrap();
    assert!(applying.locked().drop_next_keys(&decision).is_err());
    assert_eq!(real.prepared(), [true, false]);
    // A look that works takes the file of the first zone too, and each zone has its own turn.
    assert!(applying.locked().drop_next_keys(&decision).is_ok());
    assert_eq!(real.prepared(), [false, false]);
}
