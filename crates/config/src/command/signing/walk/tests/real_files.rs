//! The prepared key files of an ended change and of a start, over real files.

use signer::KeyFileError;

use super::*;
use crate::command::KeyFileFault;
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
    second.target.zone_id = String::from("other-test");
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
    applying.locked().drop_next_keys(&decision);
    assert_eq!(real.prepared(), [true, false]);
    // A look that works takes the file of the first zone too, and each zone has its own turn.
    applying.locked().drop_next_keys(&decision);
    assert_eq!(real.prepared(), [false, false]);
}
