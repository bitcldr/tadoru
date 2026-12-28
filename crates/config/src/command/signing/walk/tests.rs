//! A start over a change of signed zones that a crash left at each of its steps. The decision, the
//! version and the key files are seeded, because no path of this build makes them.
//!
//! The change moves `lab.test`, which is not signed, from serial 1 to 5, and signs `example.test`,
//! whose files stay.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use dns_proto::Serial;
use settings::live::Live;
use signer::KeyFileId;
use state::{DecisionResult, NewDecision, NewRow, SignedFact};

use tadoru_core::CommandState;

use super::*;
use crate::command::applying::owner::State;
use crate::command::signing::end::tests::prepare_version;
use crate::command::signing::key_look::tests::{
    Answers, DISCARD, FREE, IS_FREE_THERE, RETIRE, another, answers, disk_fault,
};
use crate::command::tests::disk_copy::{Tree, are_new_disks, made_once};
use crate::command::tests::roots_of;
use crate::command::witness::tests::generation::{crashed_at, records_at, replaced, running};
use crate::command::witness::tests::{NOW, state_root, wire};
use crate::command::{ConfigManager, CrashBefore, KeyCommit, KeyFiles, Payload};

mod faults;
// The keys come from `key_file_for_tests`, which a release build has not.
#[cfg(debug_assertions)]
mod real_files;
mod swaps;
// The faults of an append come from the hooks of `zone-store`, which a release build has not.
#[cfg(debug_assertions)]
mod thaws;

const FROM: [u8; 32] = [6; 32];
const TO: [u8; 32] = [7; 32];
const COMMAND: &str = "signs";

thread_local! {
    /// How many reads of a decision on this thread work, and how many fail after them.
    pub(in crate::command::signing) static UNREAD: std::cell::Cell<Option<(usize, usize)>> =
        const { std::cell::Cell::new(None) };
    /// Whether each read of the row of a change in the ledger fails on this thread.
    pub(in crate::command::signing) static UNTOLD: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The error of a read of the row of a change in the ledger, where a test asked for one.
pub(in crate::command::signing) fn untold() -> Option<StoreError> {
    UNTOLD.get().then(|| StoreError::Failed {
        operation: "reading a command",
        problem: String::from("the ledger does not read, for a test"),
    })
}

/// The error of a read of a decision, where a test asked for one.
pub(in crate::command::signing) fn unread() -> Option<StoreError> {
    let (works, fails) = UNREAD.take()?;
    let left = match works {
        0 => (0, fails - 1),
        works => (works - 1, fails),
    };
    UNREAD.set((left.1 > 0).then_some(left));
    (works == 0).then(|| StoreError::Failed {
        operation: "reading a decision",
        problem: String::from("the disk does not read, for a test"),
    })
}

fn command() -> CommandId {
    CommandId::new(COMMAND).unwrap()
}

fn at(offset: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + offset)
}

/// How the key files of a start answer.
type Keys = fn() -> Answers;

/// The key file of after is in place.
fn there() -> Answers {
    answers(Ok(Some(KeyFileId::from_octets(TO))), Ok(None))
}

/// What the copies of a [`Left`] are made of.
struct Made {
    disk: Tree,
    before: Revision,
    revision: Revision,
}

impl Made {
    fn of(left: &Left) -> Self {
        Self {
            disk: Tree::read(left.dir.path()),
            before: left.before,
            revision: left.revision,
        }
    }

    fn copied(&self) -> Left {
        Left {
            dir: self.disk.copied(),
            before: self.before,
            revision: self.revision,
        }
    }
}

/// What a crash left.
struct Left {
    dir: tempfile::TempDir,
    before: Revision,
    revision: Revision,
}

impl Left {
    /// A crash right after the decision: the generation is staged, and no row and no pointer moved.
    fn decided() -> Self {
        static MADE: OnceLock<Made> = OnceLock::new();
        Self::copied(&MADE, Self::new_decided)
    }

    fn new_decided() -> Self {
        let left = Self::staged(|_| {});
        left.decide();
        left
    }

    /// A copy of the disk of `made`, which `make` gives the first time. All copies share what a new
    /// disk draws at random.
    fn copied(made: &'static OnceLock<Made>, make: fn() -> Self) -> Self {
        made_once(made, || Made::of(&make())).copied()
    }

    /// A crash right before the decision.
    fn undecided() -> Self {
        static MADE: OnceLock<Made> = OnceLock::new();
        Self::copied(&MADE, || Self::staged(|_| {}))
    }

    /// The same on a new disk, where `first` ran before the change.
    fn staged(first: impl FnOnce(&ConfigManager)) -> Self {
        let (dir, manager, _live) = running(1);
        first(&manager);
        let before = manager.generations.current().unwrap().unwrap();
        let edit = replaced(records_at("lab.test", 5, 9));
        crashed_at(manager, CrashBefore::Rows, COMMAND, edit);
        let revision = state::ControlStore::open(&state_root(&dir))
            .unwrap()
            .get(&command())
            .unwrap()
            .unwrap()
            .revision
            .unwrap();
        Self {
            dir,
            before,
            revision,
        }
    }

    fn zone(&self, revision: Revision, id: &str, apex: &str) -> zone::Zone {
        let file = self
            .generation(revision)
            .join(format!("zones/{id}/records.zone"));
        zone::Zone::read(
            ZoneId::new(id).unwrap(),
            Name::from_text(apex).unwrap(),
            &std::fs::read_to_string(file).unwrap(),
        )
        .unwrap()
    }

    /// `example.test` at its files, with the updates of its journal on top.
    fn example(&self) -> zone::Zone {
        let files = self.zone(self.revision, "example-test", "example.test");
        let journal = self.next().with_file_name(zone_store::journal::FILE);
        let Ok(octets) = std::fs::read(journal) else {
            return files;
        };
        let journal = zone::journal::decode(&octets).unwrap();
        let updates: Vec<_> = journal.frames().map(|(_, update)| update).collect();
        files.replay_all(updates).unwrap()
    }

    fn generation(&self, revision: Revision) -> PathBuf {
        state_root(&self.dir)
            .join(crate::generation::DIRECTORY)
            .join(revision.to_string())
    }

    fn store(&self) -> SerialWitness {
        state::testing::witness(&state_root(&self.dir)).unwrap()
    }

    fn row(&self, apex: &str) -> state::WitnessRow {
        let rows = self.store().read_all().unwrap().rows;
        rows.into_iter().find(|row| row.apex == wire(apex)).unwrap()
    }

    fn serial(&self, apex: &str) -> u32 {
        self.row(apex).serial.value()
    }

    /// The basis of a write of the seed, with the pointer at `active`.
    fn basis(active: Revision) -> SigningBasis {
        SigningBasis {
            active: Some(active.value()),
            ..SigningBasis::default()
        }
    }

    /// Prepare the signed version of `example.test` and write the decision with both zones.
    fn decide(&self) {
        self.decide_shaped(FROM, TO, |_| {});
    }

    /// The same, with the key files `from` and `to` of `example.test`.
    #[cfg(debug_assertions)]
    fn decide_with(&self, from: [u8; 32], to: [u8; 32]) {
        self.decide_shaped(from, to, |_| {});
    }

    /// The same, with the target of `example.test` as `shape` leaves it.
    fn decide_shaped(&self, from: [u8; 32], to: [u8; 32], shape: impl FnOnce(&mut SigningTarget)) {
        self.decide_targets(from, to, |_| {}, shape);
    }

    /// The same, where `other` runs on the target of `lab.test` first.
    fn decide_targets(
        &self,
        from: [u8; 32],
        to: [u8; 32],
        other: impl FnOnce(&mut SigningTarget),
        shape: impl FnOnce(&mut SigningTarget),
    ) {
        let base = |apex: &str| {
            let row = self.row(apex);
            Some(BaseRow {
                serial: row.serial,
                digest: row.digest,
                digest_version: row.digest_version,
            })
        };
        let lab = self.zone(self.revision, "lab-test", "lab.test");
        let example = self.example();
        let served = self.serial("example.test") + 1;
        let change = Change::Decision {
            command: String::from(COMMAND),
        };
        let root = state_root(&self.dir);
        let version = prepare_version(&root, &example, served, to, change);
        let stays = |apex: &str, id: &str| SigningTarget {
            apex: wire(apex),
            zone_id: Some(String::from(id)),
            base: base(apex),
            row: TargetRow::Stays,
            fact: SignedFact::Keep,
            ends_hold: None,
            source: None,
            key_before: None,
            key_after: None,
            frames: None,
            permission: None,
            end: None,
            key_note: None,
            rollover: None,
            retired_name: None,
        };
        let row = |serial, digest, zone: &zone::Zone| NewRow {
            serial,
            digest,
            digest_version: self.row("lab.test").digest_version,
            expire: zone.soa().expire,
        };
        let mut unsigned = SigningTarget {
            row: TargetRow::Unsigned(row(lab.soa().serial, lab.digest().octets(), &lab)),
            source: Some(lab.digest().octets()),
            ..stays("lab.test", "lab-test")
        };
        other(&mut unsigned);
        let digest = version.version().digest.octets();
        let mut signed = SigningTarget {
            row: TargetRow::Signed(row(Serial::new(served), digest, &example)),
            fact: SignedFact::Set,
            source: Some(example.digest().octets()),
            key_before: Some(from),
            key_after: Some(to),
            ..stays("example.test", "example-test")
        };
        shape(&mut signed);
        let new = NewDecision {
            command: command(),
            kind: DecisionKind::Generation {
                revision: self.revision.value(),
                before: Some(self.before.value()),
            },
            targets: vec![unsigned, signed],
        };
        let basis = Self::basis(self.before);
        self.store().decide(&new, &basis, at(11)).unwrap();
    }

    /// Settle `apex` as a run before the crash did, with the pointer at `active`.
    fn settle(&self, active: Revision, apex: &str) {
        self.store()
            .settle(&command(), &[wire(apex)], &Self::basis(active), at(12))
            .unwrap();
    }

    fn point(&self) {
        let current = state_root(&self.dir)
            .join(crate::generation::DIRECTORY)
            .join("current");
        std::fs::write(current, format!("{}\n", self.revision)).unwrap();
    }

    /// A start with the key files of `keys`, up to the end of its recovery. `opened` runs once the
    /// store is open, before the recovery.
    fn start_with(&self, keys: Keys, opened: impl FnOnce()) -> ConfigManager {
        self.try_start(keys, opened).unwrap()
    }

    fn try_start(&self, keys: Keys, opened: impl FnOnce()) -> Result<ConfigManager, CommandError> {
        self.start_over(move || Box::new(keys()), opened)
    }

    fn start_over(
        &self,
        keys: impl Fn() -> Box<dyn KeyFiles> + Send + Sync + 'static,
        opened: impl FnOnce(),
    ) -> Result<ConfigManager, CommandError> {
        let manager = ConfigManager::open(&roots_of(&self.dir))
            .unwrap()
            .with_live(Arc::new(Live::starting()));
        let manager = crate::command::with_key_files(manager, move || Ok(keys()));
        manager.witness().open_witness(at(20)).unwrap();
        opened();
        manager.recover(at(20))?;
        Ok(manager)
    }

    fn start(&self, keys: Keys) -> ConfigManager {
        self.start_with(keys, || {})
    }

    /// Run `sql` on the state file.
    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(state_root(&self.dir).join(state::STATE_FILE))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    /// The change is made: the pointer, both rows, the ledger, and no decision.
    fn is_made(&self, manager: &ConfigManager, case: &str) {
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(self.revision),
            "{case}"
        );
        assert_eq!(self.serial("lab.test"), 5, "{case}");
        let row = ledger(manager);
        assert_eq!(row, (CommandState::Activated, None), "{case}");
        self.is_over(manager, case);
        let signed = self.store().read_all().unwrap().signing.served_signed;
        assert_eq!(signed.len(), 1, "{case}");
        assert_eq!(signed[0].key, Some(TO), "{case}");
    }

    /// The change never ran: the pointer of before, no revision, no prepared version, no decision.
    fn is_failed(&self, manager: &ConfigManager, case: &str) {
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(self.before),
            "{case}"
        );
        assert_eq!(ledger(manager).0, CommandState::Failed, "{case}");
        assert!(!self.generation(self.revision).exists(), "{case}");
        assert!(!self.next().exists(), "{case}");
        self.is_over(manager, case);
    }

    fn is_over(&self, manager: &ConfigManager, case: &str) {
        assert_eq!(self.store().decision(&command()).unwrap(), None, "{case}");
        assert_eq!(held(manager), [], "{case}");
    }

    fn next(&self) -> PathBuf {
        state_root(&self.dir).join("zones/example-test/signed.next")
    }
}

fn ledger(manager: &ConfigManager) -> (CommandState, Option<String>) {
    let row = manager.control.get(&command()).unwrap().unwrap();
    (row.state, row.problem)
}

/// What the owner of `manager` holds.
fn held(manager: &ConfigManager) -> Vec<(CommandId, State)> {
    manager.hold_applying().unwrap().locked().owner().held()
}

/// Each kind of crash that is a copy is as a new one is, and the start does with it what it does with a
/// new one. A change of a copy does not reach the next one.
/// Breaks: a kind gives the disk of the other kind. The copies share a directory.
#[test]
fn a_copy_of_a_crash_is_as_a_new_one() {
    type Make = fn() -> Left;
    let ended = |left: &Left| {
        let manager = left.start(there);
        let current = manager.generations.current().unwrap();
        (current, ledger(&manager), left.serial("lab.test"))
    };
    let kinds: [(Make, Make); 2] = [
        (|| Left::staged(|_| {}), Left::undecided),
        (Left::new_decided, Left::decided),
    ];
    for (make, copied) in kinds {
        let (one, other) = (make(), make());
        let ends = ended(&make());
        for _ in 0..2 {
            let copy = copied();
            let disks = [&one, &other].map(|left| left.dir.path());
            are_new_disks(
                disks,
                &[copy.dir.path()],
                &["commands.generation", "store.lineage", "store.made_at"],
            );
            assert_eq!((copy.before, copy.revision), (one.before, one.revision));
            assert_eq!(ended(&copy), ends);
        }
    }
}

/// A cut after each step gives the whole change at the next start, and the start after it changes
/// nothing. Breaks: leave out any one step of the walk or of the end.
#[test]
fn a_start_ends_the_change_from_each_step() {
    type Seed = fn(&Left);
    let seeds: [(&str, Seed); 5] = [
        ("decided", |_| {}),
        ("the row before the pointer", |left| {
            left.settle(left.before, "lab.test");
        }),
        ("the pointer", |left| {
            left.settle(left.before, "lab.test");
            left.point();
        }),
        ("one row after the pointer", |left| {
            left.point();
            left.settle(left.revision, "example.test");
        }),
        ("each row", |left| {
            left.point();
            left.settle(left.revision, "lab.test");
            left.settle(left.revision, "example.test");
        }),
    ];
    for (case, seed) in seeds {
        let left = Left::decided();
        seed(&left);
        let first = left.start(there);
        left.is_made(&first, case);
        drop(first);
        let second = left.start(there);
        left.is_made(&second, &format!("{case}, again"));
    }
}

/// A change with only a cleanup left is told in the ledger and holds no other writer, and its record
/// stays. A start takes it so again after a later generation moved the pointer. The row of the zone
/// whose signing ends moves after the pointer. The ledger says that the key file is not retired yet.
/// Breaks: the walk waits for the cleanup; the record
/// goes with the ledger; the start asks for the pointer of the change.
#[test]
fn a_cleanup_that_is_left_holds_no_writer() {
    let left = Left::undecided();
    let ends = |target: &mut SigningTarget| {
        target.fact = SignedFact::End;
        target.key_before = Some(FROM);
        target.permission = Some(state::Permission::asked([6; 16]));
        target.retired_name = Some(String::from("keys.retired-3.toml"));
    };
    left.decide_targets(FROM, TO, ends, |_| {});
    RETIRE.set(Some(disk_fault()));
    let said = "zone lab-test ended its signing. Its key file is not retired yet";
    let is_left = |manager: &ConfigManager, case: &str| {
        let told = (CommandState::Activated, Some(String::from(said)));
        assert_eq!(ledger(manager), told, "{case}");
        assert_eq!(held(manager), [], "{case}");
        let decision = left.store().decision(&command()).unwrap().unwrap();
        assert_eq!(decision.head.end, None, "{case}");
        assert!(is_settled(&decision), "{case}");
    };
    let manager = left.start(there);
    is_left(&manager, "the first start");
    assert_eq!(manager.generations.current().unwrap(), Some(left.revision));
    assert_eq!(left.serial("lab.test"), 5);
    let running = manager.files_of(left.revision).unwrap();
    let (node, _) = &running[std::path::Path::new("node.toml")];
    let later = Payload::ReplaceFile {
        path: PathBuf::from("node.toml"),
        content: format!("{}\n# later\n", String::from_utf8_lossy(node)),
    };
    let other = crate::command::tests::command("other", later);
    let later = manager.submit(other, at(30)).unwrap().revision;
    drop(manager);
    let manager = left.start(there);
    is_left(&manager, "a start after a later generation");
    assert_eq!(manager.generations.current().unwrap(), Some(later));
}

/// An input that did not read moves nothing: the decision, the staged row and the pointer stay, and
/// no other change is taken. The next start that reads it ends the change. Breaks: a failed look
/// counts as a conflict; the old recovery writes the staged row off or finishes it.
#[test]
fn an_input_that_does_not_read_moves_nothing() {
    let left = Left::decided();
    let manager = left.start(|| answers(Err(disk_fault()), Ok(None)));
    assert_eq!(manager.generations.current().unwrap(), Some(left.before));
    assert_eq!(ledger(&manager), (CommandState::Staged, None));
    assert_eq!(left.serial("lab.test"), 1);
    assert_eq!(held(&manager), [(command(), State::Walking)]);
    let other = crate::command::tests::command("other", replaced(records_at("lab.test", 7, 9)));
    let refused = manager.submit(other, at(30)).unwrap_err();
    assert!(
        matches!(refused, CommandError::NotSettled { .. }),
        "{refused:?}"
    );
    drop(manager);
    let manager = left.start(there);
    left.is_made(&manager, "a key file that reads");
}

/// Before the pointer, one input that is proven wrong ends the whole change, and nothing of it is
/// left. Another key file that can be the one of the zone holds it. Breaks: the change goes on with
/// the other zone; the key file is not looked at; a damaged file holds the zone.
#[test]
fn a_wrong_input_before_the_pointer_ends_the_change() {
    type Break = fn(&Left);
    let cases: [(&str, Break, Keys, bool); 5] = [
        (
            "no version",
            |left| std::fs::remove_file(left.next()).unwrap(),
            there,
            false,
        ),
        (
            "a file of the revision",
            |left| {
                let file = left
                    .generation(left.revision)
                    .join("zones/lab-test/records.zone");
                std::fs::write(file, "").unwrap();
            },
            there,
            false,
        ),
        ("another key file", |_| {}, another, true),
        ("no key file", |_| {}, || answers(Ok(None), Ok(None)), false),
        (
            "another source",
            |left| {
                left.sql("UPDATE signing_targets SET source = zeroblob(32) WHERE row = 'unsigned'");
            },
            there,
            false,
        ),
    ];
    for (case, wrong, keys, holds) in cases {
        let left = Left::decided();
        wrong(&left);
        let manager = left.start(keys);
        left.is_failed(&manager, case);
        assert_eq!(left.serial("lab.test"), 1, "{case}");
        let rows = left.store().read_all().unwrap().signing;
        assert_eq!(!rows.holds.is_empty(), holds, "{case}");
        assert_eq!(rows.served_signed.len(), 0, "{case}");
    }
}

/// A change that failed asks for the prepared key file of the zone whose key file it changed, also
/// where that is gone and only its sync is owed. A step that failed keeps the decision with one line of
/// the log, and the retry ends the change. A change with the same key file before and after asks for none.
/// Breaks: ask for no file; ask for each signed zone; let a step that failed end the change.
#[test]
fn a_change_that_failed_asks_for_its_prepared_key_file() {
    let ends = |left: &Left| {
        std::fs::remove_file(left.next()).unwrap();
        left.start(there)
    };
    let left = Left::decided();
    DISCARD.set(Ok(0));
    left.is_failed(&ends(&left), "a sync that worked");
    assert_eq!(DISCARD.get(), Ok(1));

    let left = Left::decided();
    DISCARD.set(Err(disk_fault()));
    let mut manager = None;
    let logs = crate::testing::logged(|| manager = Some(ends(&left)));
    let manager = manager.unwrap();
    assert!(logs.contains("was not settled"), "{logs}");
    assert_eq!(held(&manager), [(command(), State::Result)]);
    assert!(left.store().decision(&command()).unwrap().is_some());
    DISCARD.set(Ok(0));
    manager.settle_signing(at(30));
    left.is_failed(&manager, "the retry of a step that failed");

    let left = Left::decided();
    left.sql("UPDATE signing_targets SET key_before = key_after WHERE row = 'signed'");
    DISCARD.set(Ok(0));
    left.is_failed(&ends(&left), "the same key file");
    assert_eq!(DISCARD.get(), Ok(0));
}

/// The start looks at each prepared key file after it tried the changes of the last run, by the facts
/// that they left: here the change is the one that makes the first name served signed. Before it the look
/// opens nothing, so the line of the file that stays says that the look came after it. Breaks: no look
/// at a start; the look before the changes; the look by the facts from before them.
#[test]
fn a_start_sweeps_after_the_changes_it_ends() {
    let left = Left::decided();
    IS_FREE_THERE.set(true);
    let mut manager = None;
    let logs = crate::testing::logged(|| manager = Some(left.start(there)));
    left.is_made(&manager.unwrap(), "beside another prepared file");
    assert!(IS_FREE_THERE.replace(false));
    let line = logs
        .lines()
        .find(|line| line.contains("a prepared key file stays"));
    assert!(line.is_some_and(|line| line.contains(FREE)), "{logs}");
}

/// After the pointer a signed zone that is proven wrong fails alone: the other one is done, and the
/// row of the change says which zone failed. Break: the whole change fails, or waits for ever.
#[test]
fn a_wrong_version_after_the_pointer_fails_alone() {
    let left = Left::decided();
    left.point();
    std::fs::remove_file(left.next()).unwrap();
    let manager = left.start(there);
    assert_eq!(manager.generations.current().unwrap(), Some(left.revision));
    assert_eq!(left.serial("lab.test"), 5);
    let (state, problem) = ledger(&manager);
    assert_eq!(state, CommandState::Activated);
    assert!(problem.unwrap().contains("example-test"));
    left.is_over(&manager, "after the pointer");
}

/// A prepared key file with no known end of its rename moves no row, and the change waits. Once the
/// rename is known, the change goes on. Break: the row moves with the old key in place.
#[test]
fn the_prepared_key_file_goes_in_first() {
    fn waits() -> Answers {
        answers(
            Ok(Some(KeyFileId::from_octets(FROM))),
            Ok(Some(KeyFileId::from_octets(TO))),
        )
    }
    let left = Left::decided();
    let manager = left.start(waits);
    assert_eq!(ledger(&manager), (CommandState::Staged, None));
    assert_eq!(left.serial("lab.test"), 1);
    assert_eq!(held(&manager), [(command(), State::Walking)]);
    drop(manager);
    let manager = left.start(|| {
        let mut files = waits();
        files.commit = KeyCommit::Written;
        files
    });
    left.is_made(&manager, "a rename that is known");
}

/// The row of the zone that is not signed moves before the pointer, and the one of the signed zone
/// after it. Break: every row after the pointer.
#[test]
fn the_pointer_moves_between_the_rows() {
    let left = Left::decided();
    let served = left.serial("example.test");
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let (at_flip, root) = (std::rc::Rc::clone(&seen), state_root(&left.dir));
    crate::generation::BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            let rows = state::testing::witness(&root)
                .unwrap()
                .read_all()
                .unwrap()
                .rows;
            let serial = |apex| {
                let row = rows.iter().find(|row| row.apex == wire(apex)).unwrap();
                row.serial.value()
            };
            at_flip.set(Some((serial("lab.test"), serial("example.test"))));
        }));
    });
    let manager = left.start(there);
    assert_eq!(seen.get(), Some((5, served)));
    assert_eq!(left.serial("example.test"), served + 1);
    left.is_made(&manager, "from the decision");
}

/// The ledger never says more than the store: where the end is not proven, the row stays staged
/// and the record stays, until a later try proves it. Breaks: the ledger before the proof; no try
/// again while the server runs.
#[test]
fn an_end_that_is_not_proven_is_not_told() {
    let left = Left::decided();
    left.point();
    left.settle(left.revision, "lab.test");
    left.settle(left.revision, "example.test");
    let manager = left.start_with(there, || {
        left.sql(
            "CREATE TRIGGER no_proof BEFORE UPDATE ON witness
             BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END",
        );
    });
    assert_eq!(ledger(&manager), (CommandState::Staged, None));
    assert_eq!(held(&manager), [(command(), State::Publishing)]);
    left.sql("DROP TRIGGER no_proof");
    let end = left.store().decision(&command()).unwrap().unwrap().head.end;
    assert_eq!(end.unwrap().result, DecisionResult::Applied);
    manager.settle_signing(at(30));
    left.is_made(&manager, "a store that takes the proof");
}

/// A command that was not staged goes with its directory first. Where the directory stays, the row
/// stays too, and no other generation is taken until a later try worked. Break: the row first.
#[cfg(debug_assertions)]
#[test]
fn a_command_that_was_not_staged_leaves_no_directory() {
    let (dir, manager, _live) = running(1);
    let edit = replaced(records_at("lab.test", 5, 9));
    crashed_at(manager, CrashBefore::Mark, COMMAND, edit);
    let open = || {
        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_live(Arc::new(Live::starting()));
        manager.witness().open_witness(at(20)).unwrap();
        manager
    };
    let manager = open();
    let revision = manager
        .control
        .get(&command())
        .unwrap()
        .unwrap()
        .revision
        .unwrap();
    let directory = manager.generations.directory(revision);
    assert!(directory.is_dir());
    crate::generation::FAIL_DISCARD.with(|fail| fail.set(true));
    manager.recover(at(20)).unwrap();
    assert_eq!(ledger(&manager).0, CommandState::Received);
    assert_eq!(held(&manager), [(command(), State::Dropping)]);
    manager
        .hold_applying()
        .unwrap()
        .locked()
        .retry_signing(at(30));
    assert_eq!(ledger(&manager).0, CommandState::Failed);
    assert!(!directory.exists());
    assert_eq!(held(&manager), []);
}
