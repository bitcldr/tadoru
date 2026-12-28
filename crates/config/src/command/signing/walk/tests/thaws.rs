//! A start over a change that thaws a zone. The files of its revision are thawed already, and the
//! frame of the thaw goes into the journal after the pointer and before the row of the zone.
//!
//! The change thaws `lab.test`: with an edit to serial 5, where the zone is not signed, or with no
//! edit, where a hold keeps its row or where the change signs the zone.

use state::{Frames, FramesOf};
use zone::journal::Kind;
use zone_store::journal::{
    BEFORE_READ_AGAIN, DIRECTORY_IS_GONE, FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, Journal,
    KEEP_NEXT_TAIL, RETRACT_FAILS_AT, TEAR_NEXT_APPEND,
};

use super::*;
use crate::command::journal::hooks::updates::NO_CHAIN_FOR;
use crate::command::journal::updates::ReadFor;
use crate::command::signing::walk::{PUT_BACK, RESTORE};
use crate::command::zone_files::hooks::replace_journal_for_a_test;

/// What the target of the thaw is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    Edited,
    Held,
    Signed,
}

const EACH: [Is; 3] = [Is::Edited, Is::Held, Is::Signed];

/// What the copies of a [`Thawed`] are made of.
struct MadeThawed {
    left: Made,
    frozen: Vec<u8>,
    whole: Vec<u8>,
}

struct Thawed {
    left: Left,
    is: Is,
    /// The octets of the journal in its freeze, and with the frame of the thaw.
    frozen: Vec<u8>,
    whole: Vec<u8>,
}

impl Thawed {
    /// A crash right after the decision. All copies for one `is` share what a new disk draws at random.
    fn decided(is: Is) -> Self {
        static MADE: [OnceLock<MadeThawed>; 3] = [const { OnceLock::new() }; 3];
        let made = made_once(&MADE[is as usize], || {
            let new = Self::new_decided(is);
            MadeThawed {
                left: Made::of(&new.left),
                frozen: new.frozen,
                whole: new.whole,
            }
        });
        Self {
            left: made.left.copied(),
            is,
            frozen: made.frozen.clone(),
            whole: made.whole.clone(),
        }
    }

    fn new_decided(is: Is) -> Self {
        let (dir, manager, _live) = running(1);
        let id = ZoneId::new("lab-test").unwrap();
        let by = crate::command::tests::by_hand;
        let zones = manager.zones();
        let freeze = crate::command::tests::id("freeze");
        zones
            .freeze(
                &id,
                freeze,
                (
                    by(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                at(5),
            )
            .unwrap();
        if is == Is::Edited {
            let file = dir.path().join("config/zones/lab-test/records.zone");
            std::fs::write(file, records_at("lab.test", 5, 9)).unwrap();
        }
        let before = manager.generations.current().unwrap().unwrap();
        crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Rows)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let written = crate::command::ThawSerial::AsWritten;
            zones.thaw(
                &id,
                command(),
                (
                    by(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                at(10),
                written,
            )
        }));
        crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err());
        let row = manager.control.get(&command()).unwrap().unwrap();
        let revision = row.revision.unwrap();
        let (record, _) = ConfigManager::record_in(revision, row).unwrap().unwrap();
        drop(manager);

        let left = Left {
            dir,
            before,
            revision,
        };
        let thaw = &record.thaws[0];
        let frozen = std::fs::read(left.lab_journal()).unwrap();
        let mut whole = frozen.clone();
        let checksum = thaw.transaction().write(&mut whole).unwrap();
        let journal = record.journals[0].head.journal;
        let target = left.thaw_target(is, journal, thaw.sequence, checksum);
        let basis = Left::basis(before);
        if is == Is::Held {
            let hold = NewHold {
                apex: wire("lab.test"),
                word: HoldWord::Node,
            };
            let store = left.store();
            store
                .hold(&[hold], HoldCause::KeyFile, &basis, at(10))
                .unwrap();
        }
        // A decision has a zone that is or was signed, and one that stays as it is asks for nothing.
        let mut targets = vec![target];
        if is == Is::Edited {
            targets.push(SigningTarget {
                apex: wire("example.test"),
                zone_id: Some(String::from("example-test")),
                base: Some(left.base("example.test")),
                row: TargetRow::Stays,
                source: None,
                frames: None,
                ..targets[0].clone()
            });
        }
        let new = NewDecision {
            command: command(),
            kind: DecisionKind::Generation {
                revision: revision.value(),
                before: Some(before.value()),
            },
            targets,
        };
        left.store().decide(&new, &basis, at(11)).unwrap();
        Self {
            left,
            is,
            frozen,
            whole,
        }
    }

    fn octets(&self) -> Vec<u8> {
        std::fs::read(self.left.lab_journal()).unwrap()
    }

    fn write(&self, octets: &[u8]) {
        std::fs::write(self.left.lab_journal(), octets).unwrap();
    }

    fn start(&self) -> ConfigManager {
        self.left.start(if self.is == Is::Signed {
            there
        } else {
            no_keys
        })
    }

    /// A start with the key files of `keys`, and what it logs.
    fn logs(&self, keys: Keys) -> (ConfigManager, String) {
        let mut manager = None;
        let log = crate::testing::logged(|| manager = Some(self.left.start(keys)));
        (manager.unwrap(), log)
    }

    /// The prepared version of the signed zone.
    fn next(&self) -> PathBuf {
        self.left.lab_journal().with_file_name("signed.next")
    }

    /// The thaw is made: the frame, the row or its hold, the ledger, and no decision.
    fn is_made(&self, manager: &ConfigManager, case: &str) {
        let case = format!("{:?}, {case}", self.is);
        assert_eq!(self.octets(), self.whole, "{case}");
        let reading = zone::journal::outline(&self.octets()).unwrap();
        let kinds: Vec<Kind> = reading.frames.iter().map(|frame| frame.kind).collect();
        assert_eq!(kinds, [Kind::Freeze, Kind::Thaw], "{case}");
        let current = manager.generations.current().unwrap();
        assert_eq!(current, Some(self.left.revision), "{case}");
        let serial = match self.is {
            Is::Edited => 5,
            Is::Held => 1,
            Is::Signed => 2,
        };
        assert_eq!(self.left.serial("lab.test"), serial, "{case}");
        assert_eq!(ledger(manager), (CommandState::Activated, None), "{case}");
        self.left.is_over(manager, &case);
        self.holds(&case);
    }

    fn holds(&self, case: &str) {
        let held = self.left.store().read_all().unwrap().signing.holds;
        assert_eq!(!held.is_empty(), self.is == Is::Held, "{case}");
    }

    /// The change is open after the pointer, and its target is owed.
    fn is_owed(&self, manager: &ConfigManager, case: &str) {
        let case = format!("{:?}, {case}", self.is);
        assert_eq!(ledger(manager), (CommandState::Staged, None), "{case}");
        let current = manager.generations.current().unwrap();
        assert_eq!(current, Some(self.left.revision), "{case}");
        assert_eq!(held(manager), [(command(), State::Walking)], "{case}");
        assert_eq!(self.left.serial("lab.test"), 1, "{case}");
        let decision = self.left.store().decision(&command()).unwrap().unwrap();
        let lab = decision
            .targets
            .iter()
            .find(|target| target.target.zone_or_empty() == "lab-test");
        assert_eq!(lab.unwrap().state, TargetState::Owed, "{case}");
        self.holds(&case);
    }
}

impl Left {
    fn lab_journal(&self) -> PathBuf {
        let zones = state_root(&self.dir).join(crate::ZONES_DIR);
        zones.join("lab-test").join(zone_store::journal::FILE)
    }

    fn base(&self, apex: &str) -> BaseRow {
        let row = self.row(apex);
        BaseRow {
            serial: row.serial,
            digest: row.digest,
            digest_version: row.digest_version,
        }
    }

    fn thaw_target(
        &self,
        is: Is,
        journal: [u8; 16],
        first_sequence: u64,
        checksum: [u8; 32],
    ) -> SigningTarget {
        let lab = self.zone(self.revision, "lab-test", "lab.test");
        let row = self.row("lab.test");
        let new = NewRow {
            serial: lab.soa().serial,
            digest: lab.digest().octets(),
            digest_version: row.digest_version,
            expire: lab.soa().expire,
        };
        let signed = is == Is::Signed;
        let row = match is {
            Is::Edited => TargetRow::Unsigned(new),
            Is::Held => TargetRow::Stays,
            Is::Signed => {
                let change = Change::Decision {
                    command: String::from(COMMAND),
                };
                let serial = row.serial.value() + 1;
                let made = prepare_version(&state_root(&self.dir), &lab, serial, TO, change);
                TargetRow::Signed(NewRow {
                    serial: Serial::new(serial),
                    digest: made.version().digest.octets(),
                    ..new
                })
            }
        };
        SigningTarget {
            apex: wire("lab.test"),
            zone_id: Some(String::from("lab-test")),
            base: Some(self.base("lab.test")),
            row,
            fact: match signed {
                true => SignedFact::Set,
                false => SignedFact::Keep,
            },
            ends_hold: None,
            source: Some(lab.digest().octets()),
            key_before: signed.then_some(FROM),
            key_after: signed.then_some(TO),
            frames: Some(Frames {
                journal,
                first_sequence,
                what: FramesOf::Checksum(checksum),
            }),
            permission: None,
            end: None,
            key_note: None,
            rollover: None,
            retired_name: None,
        }
    }
}

/// A thaw needs no key, and nothing asks for one.
fn no_keys() -> Answers {
    answers(Err(disk_fault()), Err(disk_fault()))
}

/// A copy of a crash of each kind is as a new one is, and the start makes its thaw. A change of a copy
/// does not reach the next one.
/// Breaks: a kind gives the disk of another kind. The octets of the journal are those of another disk.
#[test]
fn a_copy_of_a_thaw_is_as_a_new_one() {
    for is in EACH {
        let (one, other) = (Thawed::new_decided(is), Thawed::new_decided(is));
        for _ in 0..2 {
            let copy = Thawed::decided(is);
            let disks = [&one, &other].map(|thawed| thawed.left.dir.path());
            are_new_disks(
                disks,
                &[copy.left.dir.path()],
                &[
                    "commands.generation",
                    "journal_first_revision.journal",
                    "journal_highest.journal",
                    "journal_places.journal",
                    "journals.journal",
                    "signing_targets.journal",
                    "store.lineage",
                    "store.made_at",
                ],
            );
            assert_eq!(copy.octets(), copy.frozen, "{is:?}");
            let manager = copy.start();
            copy.is_made(&manager, "a copy");
        }
    }
}

/// A cut after each step gives the whole thaw at the next start, with the exact frame and with the
/// hold where there was one, and the start after it changes nothing. A torn frame is an append of
/// ours that a cut stopped. Breaks: the row before the frame; the frame before the pointer; a held
/// zone asks for a key; the end is read from a row that never moves.
#[test]
fn a_start_ends_a_thaw_from_each_step() {
    type Seed = fn(&Thawed);
    let seeds: [(&str, Seed); 5] = [
        ("decided", |_| {}),
        ("the pointer", |thawed| thawed.left.point()),
        ("a torn frame", |thawed| {
            thawed.left.point();
            thawed.write(&thawed.whole[..thawed.whole.len() - 3]);
        }),
        ("the frame", |thawed| {
            thawed.left.point();
            thawed.write(&thawed.whole);
        }),
        ("the row", |thawed| {
            thawed.left.point();
            thawed.write(&thawed.whole);
            thawed.left.settle(thawed.left.revision, "lab.test");
        }),
    ];
    for is in EACH {
        for (case, seed) in seeds {
            let thawed = Thawed::decided(is);
            seed(&thawed);
            let manager = thawed.start();
            thawed.is_made(&manager, case);
            drop(manager);
            let manager = thawed.start();
            thawed.is_made(&manager, &format!("{case}, again"));
        }
    }
}

/// The frame comes after the pointer. Break: the append before it.
#[test]
fn the_frame_of_a_thaw_waits_for_the_pointer() {
    for is in EACH {
        let thawed = Thawed::decided(is);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let (hold, journal) = (std::rc::Rc::clone(&seen), thawed.left.lab_journal());
        crate::generation::BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_| {
                *hold.borrow_mut() = std::fs::read(&journal).unwrap();
            }));
        });
        let manager = thawed.start();
        // The hook stays for each later move of a pointer of this thread.
        crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        assert_eq!(*seen.borrow(), thawed.frozen, "{is:?}");
        thawed.is_made(&manager, "from the decision");
    }
}

/// An append that fails leaves the target owed and its row where it was, and nothing else of the
/// start tries the append after it. A frame that is in the file after a failed sync counts for
/// nothing, and the next start writes it again. Breaks: the row before the frame; an old step of
/// the start appends; the frame of a failed sync is taken as
/// there; a failed append asks for a person.
#[test]
fn a_failed_append_of_a_thaw_leaves_its_row() {
    let faults: [(&str, fn()); 5] = [
        ("the write", || FAIL_NEXT_APPEND.set(true)),
        ("a torn write", || {
            TEAR_NEXT_APPEND.set(true);
            KEEP_NEXT_TAIL.set(true);
        }),
        ("the sync", || FAIL_NEXT_SYNC.set(true)),
        ("the sync, and the frame stays", || {
            FAIL_NEXT_SYNC.set(true);
            KEEP_NEXT_TAIL.set(true);
        }),
        ("the take-back", || RETRACT_FAILS_AT.set(Some(2))),
    ];
    for is in EACH {
        for (case, fault) in faults {
            let thawed = Thawed::decided(is);
            fault();
            let keys = if is == Is::Signed { there } else { no_keys };
            let (manager, log) = thawed.logs(keys);
            RETRACT_FAILS_AT.set(None);
            thawed.is_owed(&manager, case);
            // The next start can do it, so nobody has to do a thing by hand.
            assert!(log.contains("lab-test"), "{case}: {log}");
            assert!(!log.contains("Stop the server"), "{case}: {log}");
            assert!(thawed.octets().starts_with(&thawed.frozen), "{case}");
            if !case.contains("stays") {
                assert_ne!(thawed.octets(), thawed.whole, "{case}");
            }
            drop(manager);
            let manager = thawed.start();
            thawed.is_made(&manager, case);
        }
    }
}

/// A frame of ours that the file already has is taken back and written again, because the cache can
/// hold it where the disk does not. Break: a frame that is there is taken as synced.
#[test]
fn a_frame_that_is_there_is_written_again() {
    let thawed = Thawed::decided(Is::Edited);
    thawed.left.point();
    thawed.write(&thawed.whole);
    FAIL_NEXT_APPEND.set(true);
    let manager = thawed.start();
    assert!(!FAIL_NEXT_APPEND.replace(false), "no append");
    thawed.is_owed(&manager, "a frame of before");
    assert_eq!(thawed.octets(), thawed.frozen);
}

/// What `write` puts in the place of the journal of the thaw.
type Put = fn(&Thawed);

/// Each case is another journal than the one of the thaw, with nothing of it that is ours to write
/// over.
const OTHERS: [(&str, Put); 9] = [
    ("another thaw in the place", |thawed| {
        let mut octets = thawed.frozen.clone();
        let (serial, base) = (Serial::new(1), thawed.sequence());
        let other = zone::journal::Transaction::thaw(base, serial, serial, 77, [7; 16]);
        other.write(&mut octets).unwrap();
        thawed.write(&octets);
    }),
    ("a freeze after ours", |thawed| {
        thawed.write(&thawed.whole);
        let zones = state_root(&thawed.left.dir).join(crate::ZONES_DIR);
        let id = ZoneId::new("lab-test").unwrap();
        let (mut journal, reading) = Journal::open(&zones, &id).unwrap();
        let serial = reading.frames.last().unwrap().serial_after;
        let next = thawed.sequence() + 1;
        let freeze = zone::journal::Transaction::freeze(next, serial, 78, [8; 16]);
        journal.append(&freeze).unwrap();
    }),
    ("another id", |thawed| {
        replace_journal_for_a_test(&thawed.left.lab_journal());
    }),
    ("no freeze", |thawed| {
        let header = zone::journal::outline(&thawed.frozen).unwrap().frames[0].length;
        let header = thawed.frozen.len() - usize::try_from(header).unwrap();
        thawed.write(&thawed.frozen[..header]);
    }),
    ("pruned past the freeze", |thawed| {
        let mut reading = zone::journal::outline(&thawed.frozen).unwrap();
        let freeze = reading.frames.pop().unwrap();
        (reading.header.base, reading.header.base_checksum) = (freeze.sequence, freeze.checksum);
        let mut octets = Vec::new();
        reading.header.write(&mut octets);
        thawed.write(&octets);
    }),
    ("no journal", |thawed| {
        std::fs::remove_file(thawed.left.lab_journal()).unwrap();
    }),
    ("damage", |thawed| {
        let mut octets = thawed.frozen.clone();
        let last = octets.len() - 1;
        octets[last] ^= 1;
        thawed.write(&octets);
    }),
    ("a header that does not read", |thawed| {
        thawed.write(&[0xff; 200])
    }),
    ("a link", |thawed| {
        let journal = thawed.left.lab_journal();
        let elsewhere = journal.with_file_name("elsewhere");
        std::fs::rename(&journal, &elsewhere).unwrap();
        std::os::unix::fs::symlink(elsewhere, journal).unwrap();
    }),
];

impl Thawed {
    /// The sequence of the thaw.
    fn sequence(&self) -> u64 {
        zone::journal::outline(&self.whole).unwrap().sequence()
    }
}

/// Another journal ends the change before the pointer. After the pointer nothing can take the thaw
/// back, so it stays owed, also where the zone is signed. Nobody writes to that journal, and the log
/// names the two ways out. With the journal as it was, the next start makes the thaw. Breaks: the append after another frame; the
/// take-back of a frame that is not ours; the base of a pruned journal counts as the frame.
#[test]
fn another_journal_is_none_to_write_the_thaw_to() {
    for is in EACH {
        for (case, put) in OTHERS {
            let thawed = Thawed::decided(is);
            put(&thawed);
            let manager = thawed.start();
            let (state, problem) = ledger(&manager);
            assert_eq!(state, CommandState::Failed, "{case}: {problem:?}");
            let names_it = problem.unwrap().contains("is another one than");
            assert_eq!(names_it, case == "another id", "{case}");
            thawed.left.is_over(&manager, case);

            let thawed = Thawed::decided(is);
            thawed.left.point();
            put(&thawed);
            let stands = std::fs::read(thawed.left.lab_journal()).ok();
            let log = crate::testing::logged(|| {
                let manager = thawed.start();
                thawed.is_owed(&manager, case);
                // Each of the two makes a journal with another id, where the frame fits nowhere.
                let id = ZoneId::new("lab-test").unwrap();
                assert!(manager.stopped().decide_cut(&id, None).is_err(), "{case}");
                assert!(manager.stopped().decide_remake(&id).is_err(), "{case}");
            });
            assert!(log.contains(PUT_BACK), "{case}: {log}");
            assert!(!log.contains("zone lab-test: zone"), "{case}: {log}");
            let now = std::fs::read(thawed.left.lab_journal()).ok();
            assert_eq!(now, stands, "{case}");

            let _ = std::fs::remove_file(thawed.left.lab_journal());
            thawed.write(&thawed.frozen);
            let manager = thawed.start();
            thawed.is_made(&manager, case);
        }
    }
}

/// A file that takes the name of the journal while the frame is written is not the one that has the
/// frame, so the target stays owed, and that file is as it was. Break: the look after the append
/// opens the name again, or does not ask it.
#[test]
fn a_file_that_takes_the_place_of_the_journal_stops_the_thaw() {
    let thawed = Thawed::decided(Is::Edited);
    let frozen = thawed.frozen.clone();
    BEFORE_READ_AGAIN.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path| {
            let other = path.with_file_name("other");
            std::fs::write(&other, frozen).unwrap();
            std::fs::rename(other, path).unwrap();
        }));
    });
    let manager = thawed.start();
    thawed.is_owed(&manager, "another file");
    assert_eq!(thawed.octets(), thawed.frozen);
    drop(manager);
    let manager = thawed.start();
    thawed.is_made(&manager, "another file");
}

/// The thaw has to be the one that the revision records, for the same journal. Break: the record of
/// the revision is appended with no look at the change.
#[test]
fn a_thaw_of_another_record_ends_the_change() {
    for change in [
        "frame_checksum = zeroblob(32)",
        "first_sequence = 9",
        "journal = zeroblob(16)",
        "source = zeroblob(32)",
    ] {
        let thawed = Thawed::decided(Is::Edited);
        thawed.left.sql(&format!(
            "UPDATE signing_targets SET {change} WHERE row = 'unsigned'"
        ));
        let manager = thawed.start();
        assert_eq!(ledger(&manager).0, CommandState::Failed, "{change}");
        assert_eq!(thawed.octets(), thawed.frozen, "{change}");
        thawed.left.is_over(&manager, change);
    }
}

/// A zone that fails alone after the pointer, a signed one or a held one that gets other keys, has its thaw in the journal first, because no
/// later start appends it. Where the append fails, or the journal is another one, the zone stays
/// owed, and the start that can append the frame ends the change. Another key file holds the zone all
/// the same. Break: the zone fails before the append.
#[test]
fn a_zone_fails_alone_only_with_its_thaw() {
    let faults: [(&str, Is, Keys); 3] = [
        ("a damaged version", Is::Signed, there),
        ("another key file", Is::Signed, another),
        ("another key file of a held zone", Is::Held, another),
    ];
    let delays: [(&str, Put); 3] = [
        ("at once", |_| {}),
        ("a failed append", |_| FAIL_NEXT_APPEND.set(true)),
        ("another journal", |thawed| {
            replace_journal_for_a_test(&thawed.left.lab_journal());
        }),
    ];
    for (fault, is, keys) in faults {
        for (delay, put) in delays {
            let case = format!("{fault}, {delay}");
            let thawed = Thawed::decided(is);
            thawed.left.point();
            let holds = fault != "a damaged version";
            if !holds {
                std::fs::write(thawed.next(), [0xff; 200]).unwrap();
            }
            if is == Is::Held {
                thawed.left.sql(
                    "UPDATE signing_targets SET key_before = zeroblob(32), key_after = CAST(x'07'
                     || zeroblob(31) AS BLOB)",
                );
            }
            put(&thawed);
            let is_held = |thawed: &Thawed| {
                let held = thawed.left.store().read_all().unwrap().signing.holds;
                assert_eq!(!held.is_empty(), holds, "{case}");
            };
            let (mut manager, log) = thawed.logs(keys);
            if delay != "at once" {
                assert_eq!(ledger(&manager), (CommandState::Staged, None), "{case}");
                assert_eq!(held(&manager), [(command(), State::Walking)], "{case}");
                let by_hand = delay == "another journal";
                assert_eq!(log.contains(PUT_BACK), by_hand, "{case}: {log}");
                is_held(&thawed);
                drop(manager);
                thawed.write(&thawed.frozen);
                manager = thawed.left.start(keys);
            }
            let (state, problem) = ledger(&manager);
            assert_eq!(state, CommandState::Activated, "{case}");
            assert!(problem.unwrap().contains("lab-test"), "{case}");
            assert_eq!(thawed.octets(), thawed.whole, "{case}");
            assert_eq!(thawed.left.serial("lab.test"), 1, "{case}");
            assert_eq!(manager.zones().waiting_thaw().unwrap(), None, "{case}");
            thawed.left.is_over(&manager, &case);
            is_held(&thawed);
        }
    }
}

/// A frame that went in is not written again in the same pass, because a second write that fails can
/// take it away. Here a hold of an earlier pass refuses the row after the frame. Break: the failure
/// appends again.
#[test]
fn a_frame_of_this_pass_is_written_once() {
    let thawed = Thawed::decided(Is::Signed);
    thawed.left.point();
    FAIL_NEXT_APPEND.set(true);
    drop(thawed.left.start(another));
    assert_eq!(thawed.octets(), thawed.frozen);
    BEFORE_READ_AGAIN.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_| FAIL_NEXT_APPEND.set(true)));
    });
    let manager = thawed.start();
    assert!(FAIL_NEXT_APPEND.replace(false), "a second append");
    assert_eq!(thawed.octets(), thawed.whole);
    let (state, problem) = ledger(&manager);
    assert_eq!(state, CommandState::Activated);
    assert!(problem.unwrap().contains("lab-test"));
    thawed.left.is_over(&manager, "one pass");
}

/// The revision marks a journal, and the ledger says that another one took its place. Where the
/// ledger does not read, nothing says that the marked one is the one of the zone, so the change
/// waits and nobody writes to it. Break: the marks alone are enough.
#[test]
fn a_chain_that_does_not_read_proves_no_journal() {
    for moved in [false, true] {
        let thawed = Thawed::decided(Is::Edited);
        if moved {
            thawed.left.point();
        }
        let reading = zone::journal::outline(&thawed.frozen).unwrap();
        let from = reading.header.id.octets();
        let control = state::ControlStore::open(&state_root(&thawed.left.dir)).unwrap();
        control
            .record_replacement(
                [0x5a; 16],
                "lab-test",
                0,
                [0; 32],
                thawed.left.before,
                state::Replacement::Cut {
                    from,
                    at: reading.sequence(),
                },
                state::FreezeRead::Read,
            )
            .unwrap();
        control.record_in_place([0x5a; 16]).unwrap();
        drop(control);
        NO_CHAIN_FOR.set(Some(ReadFor::Target));
        let (manager, log) = thawed.logs(no_keys);
        assert_eq!(NO_CHAIN_FOR.take(), None, "no read of the chain");
        assert!(log.contains("a chain that does not read"), "{log}");
        let at = match moved {
            true => thawed.left.revision,
            false => thawed.left.before,
        };
        assert_eq!(ledger(&manager), (CommandState::Staged, None));
        assert_eq!(manager.generations.current().unwrap(), Some(at));
        assert_eq!(held(&manager), [(command(), State::Walking)]);
        assert_eq!(thawed.octets(), thawed.frozen);
        drop(manager);
        // The control: a ledger that reads says that the journal is another one.
        let (manager, log) = thawed.logs(no_keys);
        match moved {
            true => assert!(log.contains(PUT_BACK), "{log}"),
            false => assert_eq!(ledger(&manager).0, CommandState::Failed),
        }
        assert_eq!(thawed.octets(), thawed.frozen);
    }
}

/// A directory that is not found once the journal opened says nothing about the journal. Break:
/// each name that is not found counts as a lost journal.
#[test]
fn a_name_that_is_gone_after_the_open_is_no_lost_journal() {
    for is in EACH {
        let thawed = Thawed::decided(is);
        DIRECTORY_IS_GONE.set(true);
        let manager = thawed.start();
        assert!(!DIRECTORY_IS_GONE.replace(false), "{is:?}");
        let current = manager.generations.current().unwrap();
        assert_eq!(current, Some(thawed.left.before), "{is:?}");
        assert_eq!(ledger(&manager), (CommandState::Staged, None), "{is:?}");
        drop(manager);
        let manager = thawed.start();
        thawed.is_made(&manager, "a directory that is there");
    }
}

/// The log names each zone that waits for a person, with the way out of its own fault, also beside
/// one that waits for the disk. Breaks: one line for the first zone; the journal for each fault.
#[test]
fn the_log_names_each_zone_that_waits_for_a_person() {
    type Fault = (&'static str, Put, bool);
    let faults: [Fault; 2] = [
        ("the disk", |_| FAIL_NEXT_APPEND.set(true), false),
        (
            "another journal",
            |thawed| replace_journal_for_a_test(&thawed.left.lab_journal()),
            true,
        ),
    ];
    for (case, put, by_hand) in faults {
        let thawed = Thawed::decided(Is::Edited);
        thawed.left.point();
        put(&thawed);
        thawed
            .left
            .sql("UPDATE signing_targets SET base_serial = 77 WHERE row = 'stays'");
        let (manager, log) = thawed.logs(no_keys);
        thawed.is_owed(&manager, case);
        let of = |zone: &str| {
            let zone = format!("\"{zone}\"");
            log.lines()
                .filter(|line| line.contains(&zone) && line.contains("Stop the server"))
                .collect::<Vec<_>>()
        };
        let [row] = of("example-test")[..] else {
            panic!("{case}: {log}");
        };
        assert!(
            row.contains(RESTORE) && !row.contains("updates.jnl"),
            "{row}"
        );
        let journal = of("lab-test");
        assert_eq!(journal.len(), usize::from(by_hand), "{case}: {log}");
        assert!(journal.iter().all(|line| line.contains(PUT_BACK)), "{log}");
        assert!(log.contains("zone lab-test: "), "{case}: {log}");
    }
}
