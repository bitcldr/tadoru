//! A change of keys that signs a zone for the first time: with and without a row in the serial witness,
//! and with and without a key file.

use super::*;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::walk::tests::UNREAD as UNREAD_DECISION;
use crate::command::witness::tests::offline;

/// Whether the zone has an unsigned row in the witness, and whether it has a key file.
type Starts = (bool, bool);

const STARTS: [Starts; 4] = [(false, false), (false, true), (true, false), (true, true)];

/// A zone with a policy that no version was made of.
pub(super) struct First {
    pub(super) disk: Disk,
    pub(super) keys: Store,
    pub(super) from: Option<KeyFileId>,
    /// The serial of its row.
    serial: Option<u32>,
}

impl First {
    pub(super) fn new((has_row, has_key): Starts) -> Self {
        let disk = Disk::new();
        offline(&disk.dir, NOW + 2, |manager| {
            let edit = command("policy", replace(META, &signed_for(14)));
            with_later_build(|| manager.submit(edit, at(2))).unwrap();
        });
        if !has_row {
            disk.outside("DELETE FROM witness WHERE zone_id = 'example-test'");
        }
        let keys = Store::of(&disk);
        if !has_key {
            keys.take(CURRENT);
        }
        let first = Self {
            from: keys.identity(CURRENT),
            disk,
            keys,
            serial: None,
        };
        let serial = first.row().map(|row| row.serial.value());
        assert_eq!(serial.is_some(), has_row);
        Self { serial, ..first }
    }

    fn row(&self) -> Option<WitnessRow> {
        let store = state::testing::witness(&state_root(&self.disk.dir)).unwrap();
        let rows = store.read_all().unwrap().rows;
        rows.into_iter().find(|row| row.apex == wire(APEX))
    }

    fn served_key(&self) -> Option<KeyFileId> {
        served_key_of(&self.disk)
    }

    pub(super) fn start(&self) -> Server {
        self.disk
            .start_with(Clock::Synchronized, T0, self.keys.clone())
    }

    /// The zone serves the version `serial` of the key file in place, and nothing of the change is open.
    fn is_signed(&self, server: &Server, serial: Option<u32>, case: &str) {
        assert!(serial.is_some() && serial > self.serial, "{case}");
        assert_eq!(server.serves().ok(), serial, "{case}");
        assert_eq!(self.row().map(|row| row.serial.value()), serial, "{case}");
        assert_eq!(self.disk.files(), (true, false), "{case}");
        assert_eq!(self.keys.loaded(), [CURRENT], "{case}");
        assert_ne!(self.keys.identity(CURRENT), self.from, "{case}");
        assert_eq!(self.served_key(), self.keys.identity(CURRENT), "{case}");
        assert!(!self.disk.is_open(), "{case}");
    }

    /// The zone waits for its first signature with the key file `key`, and it has no version.
    pub(super) fn waits(&self, server: &Server, key: Option<KeyFileId>, case: &str) {
        let waits = Err(String::from(Zone::WAITS_FOR_SIGNATURE));
        assert_eq!(server.serves(), waits, "{case}");
        assert_eq!(server.zone().explicit_stop(), None, "{case}");
        assert_eq!(
            self.row().map(|row| row.serial.value()),
            self.serial,
            "{case}"
        );
        assert_eq!(self.disk.files(), (false, false), "{case}");
        assert!(self.keys.octets(NEXT).is_none(), "{case}");
        assert_eq!(self.keys.identity(CURRENT), key, "{case}");
        assert_eq!(self.served_key(), None, "{case}");
        assert!(!self.disk.is_open(), "{case}");
    }
}

/// The first version of a zone comes with its new key file, and it serves after a start too. A repeat
/// gets the answer of the first run.
/// Breaks: a zone with no row gets no version. A zone with no key file is refused.
#[test]
fn a_change_of_keys_signs_a_zone_for_the_first_time() {
    for starts in STARTS {
        let case = format!("{starts:?}");
        let first = First::new(starts);
        let server = first.start();
        first.waits(&server, first.from, &case);
        let done = server.change("k").unwrap();
        first.is_signed(&server, done.serial, &case);
        drop(server);
        let server = first.start();
        first.is_signed(&server, done.serial, &case);
        assert_eq!(server.change("k").unwrap(), done, "{case}");
    }
}

/// A first change that fails, before or after its decision, leaves the zone as one that waits for its
/// first signature, and no line of the log names a version that is lost. The next change works.
/// Breaks: the failure needs a version of before. The end of a stop at a start tells a loss.
#[test]
fn a_first_change_that_fails_leaves_a_zone_that_waits() {
    for starts in STARTS {
        for fails in ["prepare", "commit", "sync of commit", "a start"] {
            let case = format!("{starts:?}, {fails}");
            let first = First::new(starts);
            let mut server = first.start();
            let mut key = first.from;
            let logs = crate::testing::informed(|| {
                match fails {
                    "a start" => first.keys.fail("commit", STEP, usize::MAX),
                    "sync of commit" => first.keys.fail_the_sync(),
                    step => first.keys.fail(step, STEP, usize::MAX),
                }
                let done = server.change("k");
                assert!(done.is_err(), "{case}: {done:?}");
                assert_eq!(is_open(&done), fails != "prepare", "{case}: {done:?}");
                if fails == "a start" {
                    UNREAD_DECISION.set(Some((0, 1)));
                    server = first.start();
                    assert!(UNREAD_DECISION.take().is_none(), "{case}");
                    let stop = server.zone().explicit_stop().map(String::from);
                    assert!(stop.is_some(), "{case}");
                }
                if fails == "sync of commit" {
                    key = first.keys.identity(CURRENT);
                }
                if fails != "prepare" {
                    std::fs::remove_file(first.disk.path(Which::Next)).unwrap();
                }
                first.keys.heal();
                assert!(server.settle().is_empty(), "{case}");
            });
            assert_eq!(server.state("k"), CommandState::Failed, "{case}");
            assert!(!logs.contains("is gone or damaged"), "{case}: {logs}");
            first.waits(&server, key, &case);
            drop(server);
            let server = first.start();
            first.waits(&server, key, &case);
            let done = server.change("k2").unwrap();
            first.is_signed(&server, done.serial, &case);
        }
    }
}

/// A stop of the server at each durable step of a first change, and then two starts with the same end.
/// Breaks: the start gives a change with no version of before no walk. It serves the zone unsigned.
#[test]
fn a_start_ends_a_first_change_from_each_step() {
    for starts in STARTS {
        for (at, applies) in [
            ("no decision", false),
            ("the decision", true),
            ("the rename", true),
            ("the sync of the rename", true),
            ("the result", true),
        ] {
            let case = format!("{starts:?}, {at}");
            let first = First::new(starts);
            let server = first.start();
            // The proof of a zone with no row puts one in and takes it out again.
            let no_new_row = "CREATE TRIGGER no_new_row BEFORE INSERT ON witness
                              BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END";
            if at.ends_with("decision") {
                first.disk.outside(no_new_row);
            }
            match at {
                "no decision" => {
                    stop_proofs(&first.disk, None);
                    server.store(state::SerialWitness::fail_next_write);
                }
                "the decision" => {
                    stop_proofs(&first.disk, None);
                    server.store(state::SerialWitness::fail_next_write_after_commit);
                }
                "the rename" => first.keys.fail("commit", STEP, usize::MAX),
                "the sync of the rename" => first.keys.fail_the_sync(),
                _ => stop_ledger(&first.disk),
            }
            let done = server.change("k");
            assert!(is_open(&done), "{case}: {done:?}");
            drop(server);
            first.keys.heal();
            match at {
                "no decision" | "the decision" => {
                    let_proofs(&first.disk);
                    first.disk.outside("DROP TRIGGER no_new_row");
                }
                "the result" => first.disk.outside("DROP TRIGGER no_end"),
                _ => {}
            }
            let mut last = None;
            for _ in 0..2 {
                let server = first.start();
                if applies {
                    let serial = server.change("k").unwrap().serial;
                    first.is_signed(&server, serial, &case);
                    assert_eq!(*last.get_or_insert(serial), serial, "{case}");
                } else {
                    first.waits(&server, first.from, &case);
                    assert_eq!(server.state("k"), CommandState::Failed, "{case}");
                }
            }
        }
    }
}
