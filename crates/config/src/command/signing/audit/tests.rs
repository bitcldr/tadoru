//! The end of an override that a cut left at each of its steps. The steps are seeded, because no
//! path of this build makes them.

use state::{
    AuditState, Cleanup, ControlStore, DecisionEnd, DecisionHead, DecisionResult, NewOverride,
    Permission, SerialWitness, ServedKey, SignedFact, SigningBasis, SigningRelease, SigningTarget,
    StoredTarget,
};
use tadoru_core::{Acting, Revision};
use zone::signed_file::Change;

use super::*;
use crate::command::ConfigManager;
use crate::command::signing::guard::tests::{at as answers, hold, id, word};
use crate::command::signing::start::serve_of;
use crate::command::signing::start::tests::Fixture;
use crate::command::signing::walk::tests::UNREAD;
use crate::command::tests::roots_of;
use crate::command::witness::tests::restores::{built_with, copy_of, staged_ledger};
use crate::command::witness::tests::{NOW, RESTORE, started, wire};

const APEX: &str = "example.test";
const AUDIT: [u8; 16] = [9; 16];
const COMMAND: &str = "serve-it";

fn command() -> CommandId {
    CommandId::new(COMMAND).unwrap()
}

fn at(offset: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + offset)
}

fn asked(apex: &[u8], way: OverrideWay) -> OverrideRow {
    OverrideRow {
        audit: AUDIT,
        command: command(),
        apex: apex.to_vec(),
        asked: way,
        actor: String::from("admin"),
        shown: String::from("held"),
        said: String::from("serve it"),
        state: AuditState::Received,
        result: None,
        received_at: at(3),
        settled_at: None,
    }
}

/// A held zone that a person ended the hold of, and then a cut.
struct Cut {
    fixture: Fixture,
    before: u32,
}

impl Cut {
    /// A cut right after the audit row.
    fn after_the_row() -> Self {
        let fixture = Fixture::new();
        hold(&fixture.dir, APEX);
        let before = fixture.serial();
        let cut = Self { fixture, before };
        cut.asks();
        cut
    }

    /// The audit row of the person.
    fn asks(&self) {
        self.asks_for(OverrideWay::Serve);
    }

    fn asks_for(&self, way: OverrideWay) {
        let row = asked(&wire(APEX), way);
        let new = NewOverride {
            audit: row.audit,
            command: &row.command,
            apex: &row.apex,
            asked: row.asked,
            actor: &row.actor,
            by: &Acting::socket("uid:0"),
            shown: &row.shown,
            said: &row.said,
        };
        let ledger = ControlStore::open(&self.fixture.root()).unwrap();
        ledger.record_override(&new, at(3)).unwrap();
    }

    /// A cut right after the write that ended the hold, whose receipt names `audit`.
    fn after_the_release(audit: [u8; 16]) -> Self {
        let cut = Self::after_the_row();
        cut.releases(audit);
        cut
    }

    /// The write that ends the hold, whose receipt names `audit`.
    fn releases(&self, audit: [u8; 16]) {
        self.releases_from(ServedKey::NotServed, audit);
    }

    /// A cut right after the write that gave a zone with no hold another key file, whose receipt names
    /// `audit`.
    fn after_another_key(audit: [u8; 16]) -> Self {
        const OLD: [u8; 32] = [5; 32];
        let cut = Self::after_the_release(audit);
        // The end of the hold, whose row and receipt go.
        assert_eq!(cut.start(), "serves");
        assert!(!cut.has_receipt());
        cut.run(
            state::STATE_FILE,
            &format!(
                "DELETE FROM signing_overrides; UPDATE served_signed SET key = x'{}'",
                "05".repeat(OLD.len())
            ),
        );
        cut.asks();
        cut.releases_from(ServedKey::Is(OLD), audit);
        cut
    }

    /// [`Self::releases`] of a zone whose last version is one of `served_key`.
    fn releases_from(&self, served_key: ServedKey, audit: [u8; 16]) {
        let header = self.fixture.prepare(3, Change::Release { audit });
        let row = self.fixture.row();
        let active = self.running().value();
        let serve = serve_of(
            (&id(), &wire(APEX)),
            Some(&row),
            &self.fixture.zone,
            &header,
            active,
        );
        let store = self.store();
        let release = SigningRelease {
            serve,
            source: self.fixture.zone.source_digest().octets(),
            hold: store.read_all().unwrap().signing.holds.first().cloned(),
            served_key,
            command: &command(),
            audit,
        };
        let basis = SigningBasis {
            active: Some(active),
            ..SigningBasis::default()
        };
        store.release(&release, &basis, at(4)).unwrap();
    }

    fn running(&self) -> Revision {
        let manager = ConfigManager::open(&roots_of(&self.fixture.dir)).unwrap();
        manager.generations.current().unwrap().unwrap()
    }

    fn store(&self) -> SerialWitness {
        state::testing::witness(&self.fixture.root()).unwrap()
    }

    fn row(&self) -> OverrideRow {
        let ledger = ControlStore::open(&self.fixture.root()).unwrap();
        ledger.signing_override(&command()).unwrap().unwrap()
    }

    fn is_held(&self) -> bool {
        !self.store().read_all().unwrap().signing.holds.is_empty()
    }

    fn has_receipt(&self) -> bool {
        self.store().decision(&command()).unwrap().is_some()
    }

    fn run(&self, file: &str, sql: &str) {
        let file = self.fixture.root().join(file);
        let connection = rusqlite::Connection::open(file).unwrap();
        connection.execute_batch(sql).unwrap();
    }

    /// Start, and give the first word of the answer of the zone.
    fn start(&self) -> String {
        let (_manager, live) = self.fixture.start().unwrap();
        word(&answers(&live, APEX)).to_owned()
    }
}

/// A cut after the audit row and before the write of the witness: the hold stands, the row says that
/// nothing was carried out, and each later start says the same.
/// Breaks: a row with no receipt stays at `received`. It counts as applied.
#[test]
fn an_override_that_was_not_carried_out_fails() {
    let cut = Cut::after_the_row();
    let mut ended = None;
    for start in [1, 2] {
        assert_ne!(cut.start(), "serves", "{start}");
        assert!(cut.is_held(), "{start}");
        assert_eq!(cut.fixture.serial(), cut.before, "{start}");
        let row = cut.row();
        assert_eq!(row.state, AuditState::Failed, "{start}");
        assert_eq!(
            row.result.as_deref(),
            Some(&*not_carried_out(&row)),
            "{start}"
        );
        assert_eq!(ended.get_or_insert(row.clone()), &row, "{start}");
    }
}

/// A cut after the write of the witness and before the publication: the start serves the version,
/// gives it its name, ends the row as applied and lets the receipt go. The hold does not come back.
/// Breaks: the receipt is not looked at. The receipt goes before the row has its end. It stays.
#[test]
fn an_override_that_was_carried_out_is_applied() {
    let cut = Cut::after_the_release(AUDIT);
    assert_eq!(cut.fixture.files(), (false, true));
    for start in [1, 2] {
        assert_eq!(cut.start(), "serves", "{start}");
        assert!(!cut.is_held(), "{start}");
        assert_eq!(cut.fixture.files(), (true, false), "{start}");
        assert_eq!(cut.fixture.serial(), cut.before + 3, "{start}");
        let row = cut.row();
        assert_eq!(row.state, AuditState::Applied, "{start}");
        let answer = row.result.unwrap();
        let serial = (cut.before + 3).to_string();
        assert!(answer.ends_with(&serial), "{answer}");
        assert!(!cut.has_receipt(), "{start}");
    }
}

/// A row that has its end keeps it, and the receipt that a cut left goes.
/// Break: only the rows with no end are looked at.
#[test]
fn a_receipt_goes_where_its_row_has_its_end() {
    let cut = Cut::after_the_release(AUDIT);
    let ledger = ControlStore::open(&cut.fixture.root()).unwrap();
    let row = cut.row();
    let end = OverrideEnd::Applied("as it was said");
    ledger.settle_override(&row, end, at(5)).unwrap();
    drop(ledger);
    assert_eq!(cut.start(), "serves");
    assert_eq!(cut.row().result.as_deref(), Some("as it was said"));
    assert!(!cut.has_receipt());
}

/// The receipt of another override says nothing of the row, and it stays with a line in the log.
/// Break: the id of the audit row is not compared.
#[test]
fn a_receipt_of_another_override_says_nothing() {
    let cut = Cut::after_the_release([8; 16]);
    for start in [1, 2] {
        assert_eq!(cut.start(), "serves", "{start}");
        assert_eq!(cut.row().state, AuditState::Failed, "{start}");
        assert!(cut.has_receipt(), "{start}");
    }
}

/// A restore makes each receipt void and holds the zone again. With the ledger of this node, the row
/// is applied as before, because its work was done. With another ledger, whose row is of another
/// override, that row fails and the receipt goes all the same.
/// Breaks: a void receipt stays where no row fits it. One goes whose row still waits.
#[test]
fn no_receipt_from_before_a_restore_stays() {
    for keeps_ledger in [true, false] {
        let audit = if keeps_ledger { AUDIT } else { [7; 16] };
        let cut = Cut::after_the_release(audit);
        let restore = state::RestoreSigning {
            keeps_ledger,
            ..RESTORE
        };
        cut.store().restore_signing(&restore, at(5)).unwrap();
        assert!(cut.has_receipt());
        for _ in 0..2 {
            cut.start();
            let expected = match keeps_ledger {
                true => AuditState::Applied,
                false => AuditState::Failed,
            };
            assert_eq!(cut.row().state, expected, "{keeps_ledger}");
            assert!(!cut.has_receipt(), "{keeps_ledger}");
            assert!(cut.is_held());
        }
    }
}

/// The ledger of an archive has an override with no end. Where the witness of the archive has its
/// receipt, the start after the restore says that it was carried out. Where this node carried it out
/// after the backup, nothing of the archive says so, and the restore itself ends it as unknown, also for
/// an archive with no witness. Where the archive has no
/// ledger, the one of this node stays, and its receipt counts. The zone is held again in each case, and
/// no receipt stays.
/// Breaks: the restore leaves the row to the start, which says that nothing was carried out. The receipt
/// of this node counts beside the ledger of an archive. The ledger of this node counts as one of an
/// archive. An archive with no witness ends nothing.
#[test]
fn an_override_that_came_with_a_restore_ends_by_its_archive() {
    let (before, after) = ("before the backup", "after the backup");
    for (carried_out, keeps_ledger, has_witness, expected) in [
        (before, false, true, AuditState::Applied),
        (after, false, true, AuditState::Unknown),
        (after, false, false, AuditState::Unknown),
        (after, true, true, AuditState::Applied),
    ] {
        let case = format!("{carried_out}, {keeps_ledger}, {has_witness}");
        let is_in_archive = carried_out == before;
        let cut = Cut::after_the_row();
        if is_in_archive {
            cut.releases(AUDIT);
        }
        let (_copy_dir, copy) = copy_of(&cut.fixture.dir);
        let staged = tempfile::tempdir().unwrap();
        staged_ledger(&cut.fixture.dir, staged.path())
            .close()
            .unwrap();
        if !is_in_archive {
            cut.releases(AUDIT);
        }
        let kept = state::state_file::RestoreWitness::Kept;
        let restore = state::RestoreSigning {
            keeps_ledger,
            ..RESTORE
        };
        let dir = &cut.fixture.dir;
        let copy = has_witness.then_some(&copy);
        built_with(restore, dir, staged.path(), copy, NOW + 5, kept);
        // The restore writes an unknown end itself, and a start gives each other one.
        let published = match expected {
            AuditState::Unknown => AuditState::Unknown,
            _ => AuditState::Received,
        };
        assert_eq!(cut.row().state, published, "{case}");
        for _ in 0..2 {
            cut.start();
            assert_eq!(cut.row().state, expected, "{case}");
            assert!(!cut.has_receipt(), "{case}");
            assert!(cut.is_held(), "{case}");
        }
    }
}

/// The archive of a backup has the receipt of a stated list and the row of its command with no end. After
/// the restore the row ends as applied, and the list is gone. So its answer says that a restore ends the
/// statement, and it does not say that the list counts.
/// Breaks: the answer says that the list counts. The restore keeps the list, or the row ends as unknown.
#[test]
fn the_answer_to_a_stated_list_holds_after_a_restore() {
    let cut = Cut::after_the_release(AUDIT);
    assert_eq!(cut.start(), "serves");
    cut.run(state::STATE_FILE, "DELETE FROM signing_overrides");
    cut.asks_for(OverrideWay::StateList);
    let store = cut.store();
    let served = store.read_all().unwrap().signing.served_signed.remove(0);
    let (command, apex) = (command(), wire(APEX));
    let said = state::SaidStep {
        command: &command,
        audit: AUDIT,
        apex: &apex,
        zone_id: "example-test",
        key_identity: served.key.unwrap(),
        serial: served.brought.map(|brought| brought.serial),
        goal: 0,
    };
    let basis = SigningBasis {
        active: Some(cut.running().value()),
        ..SigningBasis::default()
    };
    let servers = [std::net::SocketAddr::from(([192, 0, 2, 1], 53))];
    store.state_list(&said, &servers, &basis, at(4)).unwrap();
    drop(store);

    let dir = &cut.fixture.dir;
    let (_copy_dir, copy) = copy_of(dir);
    let staged = tempfile::tempdir().unwrap();
    staged_ledger(dir, staged.path()).close().unwrap();
    let kept = state::state_file::RestoreWitness::Kept;
    built_with(RESTORE, dir, staged.path(), Some(&copy), NOW + 5, kept);
    cut.start();
    assert_eq!(cut.store().read_all().unwrap().signing.lists, []);
    let row = cut.row();
    assert_eq!(row.state, AuditState::Applied);
    let answer = row.result.unwrap();
    assert!(answer.contains("or with a restore"), "{answer}");
    assert!(!answer.contains("counts"), "{answer}");
}

/// Where the ledger or the witness fails after the publication, the zone serves, and a later pass of
/// the watcher ends the override. No restart is needed.
/// Breaks: the failure is forgotten. The receipt goes where the row did not get its end.
#[test]
fn an_end_that_fails_is_tried_again() {
    let of_ledger = "CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
         BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END";
    let of_witness = "CREATE TRIGGER no_end BEFORE DELETE ON signing_decisions
         BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END";
    let stands = |manager: &ConfigManager| {
        let row = manager.control.signing_override(&command()).unwrap();
        row.unwrap().state
    };
    for (trigger, state) in [
        (of_ledger, AuditState::Received),
        (of_witness, AuditState::Applied),
    ] {
        let cut = Cut::after_the_release(AUDIT);
        // The open of the ledger refuses a trigger that is not its own, so it comes after that.
        let breaks = |_: &ConfigManager| cut.run(state::STATE_FILE, trigger);
        let (manager, live, _witness, replayed) = started(&cut.fixture.dir, NOW + 10, breaks);
        replayed.unwrap();
        assert_eq!(answers(&live, APEX), "serves");
        assert_eq!(stands(&manager), state);
        assert!(cut.has_receipt());
        manager.settle_signing(at(11));
        assert!(cut.has_receipt());
        cut.run(state::STATE_FILE, "DROP TRIGGER no_end");
        manager.settle_signing(at(12));
        assert_eq!(stands(&manager), AuditState::Applied);
        assert!(!cut.has_receipt());
    }
}

/// While the row of the witness is not proven, the start ends before it publishes anything, and it
/// names the zone. No row of the ledger gets an end.
/// Breaks: a failed proof is passed over. Only the rows with no end are proven.
#[test]
fn a_start_ends_where_an_override_is_not_proven() {
    let aborts = "CREATE TRIGGER no_write BEFORE UPDATE ON witness
         BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END";
    for has_end in [false, true] {
        let cut = Cut::after_the_release(AUDIT);
        if has_end {
            let ledger = ControlStore::open(&cut.fixture.root()).unwrap();
            let row = cut.row();
            let end = OverrideEnd::Applied("as it was said");
            ledger.settle_override(&row, end, at(5)).unwrap();
        }
        let before = cut.row();
        cut.run(state::STATE_FILE, aborts);
        let manager = ConfigManager::open(&roots_of(&cut.fixture.dir)).unwrap();
        let _witness = manager.witness().open_witness(at(10)).unwrap();
        let error = manager.recover(at(10)).unwrap_err().to_string();
        assert!(error.contains("no write, for a test"), "{error}");
        assert!(error.contains(APEX), "{error}");
        assert!(error.contains("start the server again"), "{error}");
        drop(manager);
        assert_eq!(cut.row(), before);
        assert!(cut.has_receipt());
        cut.run(state::STATE_FILE, "DROP TRIGGER no_write");
        assert_eq!(cut.start(), "serves");
        assert_eq!(cut.row().state, AuditState::Applied);
    }
}

/// A row of the overrides with no end does not read, so the ledger gives none of them.
pub(in crate::command::signing) const BAD_OVERRIDE: &str = "PRAGMA ignore_check_constraints = ON;
     INSERT INTO signing_overrides
         (audit, command, apex, asked, actor, shown, said, state, received_at)
     VALUES (zeroblob(16), 'bad', x'03626164047465737400', 'a word of no build', 'a', '', '',
             'received', 0)";

/// The ledger gives no override that has no end, because one row of them does not read. The start proves
/// the name of each receipt all the same, also of a release that ended no hold and gave the zone another
/// key file. Where that proof fails, the start ends before it publishes anything, and it names the zone.
/// Break: a receipt names only what ended a signing or a hold.
#[test]
fn a_start_proves_each_receipt_where_the_ledger_gives_no_override() {
    for is_held in [true, false] {
        let cut = match is_held {
            true => Cut::after_the_release(AUDIT),
            false => Cut::after_another_key(AUDIT),
        };
        let ends_hold = |stored: &StoredTarget| stored.target.ends_hold.is_some();
        let receipt = cut.store().decision(&command()).unwrap().unwrap();
        assert_eq!(receipt.targets.iter().any(ends_hold), is_held);
        cut.run(state::STATE_FILE, BAD_OVERRIDE);
        let manager = ConfigManager::open(&roots_of(&cut.fixture.dir)).unwrap();
        manager.control.received_overrides().unwrap_err();
        drop(manager);
        cut.run(
            state::STATE_FILE,
            "CREATE TRIGGER no_write BEFORE UPDATE ON witness
             BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END",
        );
        let manager = ConfigManager::open(&roots_of(&cut.fixture.dir)).unwrap();
        let witness = manager.witness().open_witness(at(10)).unwrap();
        let error = manager.recover(at(10)).unwrap_err().to_string();
        drop((manager, witness));
        assert!(error.contains("no write, for a test"), "{is_held}: {error}");
        assert!(error.contains(APEX), "{is_held}: {error}");
        assert_eq!(cut.row().state, AuditState::Received, "{is_held}");
        assert!(cut.has_receipt(), "{is_held}");
        cut.run(state::STATE_FILE, "DROP TRIGGER no_write");
        assert_eq!(cut.start(), "serves", "{is_held}");
        assert_eq!(cut.row().state, AuditState::Applied, "{is_held}");
        assert!(!cut.has_receipt(), "{is_held}");
    }
}

/// A receipt does not read at a start. Its name comes from the first read of the witness, so the start
/// proves the row and serves the zone. A pass that does not read it either leaves the receipt and its
/// override, and another override gets its own end in that pass. A later pass that reads it ends it.
/// Breaks: the read that failed stops the start. The row of the name is not proven. The override gets an
/// end with no look at its receipt. The pass stops at the receipt.
#[test]
fn a_start_goes_on_where_a_receipt_does_not_read() {
    let aborts = "CREATE TRIGGER no_write BEFORE UPDATE ON witness
         BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END";
    // An override with no end in the ledger is read once more than one that has its end.
    for (has_end, works) in [(false, 0), (false, 1), (true, 0)] {
        let case = format!("{has_end}, {works}");
        let cut = Cut::after_the_release(AUDIT);
        if has_end {
            let ledger = ControlStore::open(&cut.fixture.root()).unwrap();
            let end = OverrideEnd::Applied("as it was said");
            ledger.settle_override(&cut.row(), end, at(5)).unwrap();
        }
        let before = cut.row();
        cut.run(state::STATE_FILE, aborts);
        let manager = ConfigManager::open(&roots_of(&cut.fixture.dir)).unwrap();
        let witness = manager.witness().open_witness(at(10)).unwrap();
        UNREAD.set(Some((works, usize::MAX)));
        let error = manager.recover(at(10)).unwrap_err().to_string();
        assert!(error.contains("no write, for a test"), "{case}: {error}");
        assert!(error.contains(APEX), "{case}: {error}");
        drop((manager, witness));
        cut.run(state::STATE_FILE, "DROP TRIGGER no_write");

        UNREAD.set(Some((works, usize::MAX)));
        let (manager, live) = cut.fixture.start().unwrap();
        assert_eq!(answers(&live, APEX), "serves", "{case}");
        assert!(UNREAD.take().is_some());
        if works == 0 {
            // The first read of this pass fails, and it is the one of the receipt.
            let other = CommandId::new("the-other").unwrap();
            let row = asked(&wire("other.test"), OverrideWay::Serve);
            let new = NewOverride {
                audit: [8; 16],
                command: &other,
                apex: &row.apex,
                asked: row.asked,
                actor: &row.actor,
                by: &Acting::socket("uid:0"),
                shown: &row.shown,
                said: &row.said,
            };
            manager.control.record_override(&new, at(11)).unwrap();
            manager.locked_for_tests(|locked| locked.owes_an_end(&other, "it waits, for a test"));
            UNREAD.set(Some((0, 1)));
            manager.settle_signing(at(11));
            assert_eq!(UNREAD.take(), None, "{case}");
            assert_eq!(cut.row(), before, "{case}");
            assert!(cut.has_receipt(), "{case}");
            let ended = manager.control.signing_override(&other).unwrap().unwrap();
            assert_eq!(ended.state, AuditState::Failed, "{case}");
        }
        manager.settle_signing(at(12));
        assert_eq!(cut.row().state, AuditState::Applied, "{case}");
        assert!(!cut.has_receipt(), "{case}");
    }
}

/// A receipt that names `apex`, with the end `end` and its target in `state`.
fn receipt(
    kind: DecisionKind,
    end: Option<(DecisionResult, Option<&str>)>,
    (state, problem): (TargetState, Option<&str>),
) -> SigningDecision {
    SigningDecision {
        head: DecisionHead {
            command: command(),
            kind,
            restore: None,
            decided_at: at(4),
            end: end.map(|(result, problem)| DecisionEnd {
                result,
                at: at(4),
                problem: problem.map(String::from),
                made: None,
            }),
        },
        targets: vec![StoredTarget {
            target: SigningTarget {
                apex: wire(APEX),
                zone_id: Some(String::from("example-test")),
                base: None,
                row: TargetRow::Stays,
                fact: SignedFact::End,
                ends_hold: None,
                source: None,
                key_before: None,
                key_after: None,
                frames: None,
                end: None,
                permission: Some(Permission::asked(AUDIT)),
                retired_name: None,
                key_note: None,
                rollover: None,
            },
            state,
            cleanup: Cleanup::None,
            problem: problem.map(String::from),
        }],
    }
}

/// The rule of the end, for each state of a receipt, and for a receipt that another part says is of
/// another override.
/// Breaks: a void receipt with its work done fails, or one that a restore says was made. The end of a
/// signing waits for its old files. One of the four parts is not compared.
#[test]
fn the_receipt_alone_says_the_end() {
    use DecisionResult::{Applied, Failed, Void};
    let done = (TargetState::Done, None);
    let failed = |problem: &str| Verdict::Failed(String::from(problem));
    let ended = || Verdict::Applied(String::from("the signing ended"));
    let says =
        |words: &str| Verdict::Applied(format!("{words}zone example-test ended its signing"));
    let restored_first = format!("{}; ", crate::command::signing::owed::RESTORED);
    let row = asked(&wire(APEX), OverrideWay::Leave);
    let leave = |end, target| receipt(DecisionKind::Leave, end, target);
    for (receipt, verdict) in [
        (leave(None, done), says("")),
        (leave(None, (TargetState::Owed, None)), Verdict::Open),
        (leave(Some((Applied, None)), done), says("")),
        (leave(Some((Void, None)), done), says(&restored_first)),
        (
            leave(Some((Void, None)), (TargetState::Owed, None)),
            failed(ENDED),
        ),
        (
            leave(Some((Failed, Some("whole"))), (TargetState::Failed, None)),
            failed("whole"),
        ),
        (
            leave(
                Some((Failed, Some("whole"))),
                (TargetState::Failed, Some("own")),
            ),
            failed("own"),
        ),
    ] {
        assert_eq!(judge(&row, Some(&receipt)), verdict, "{receipt:?}");
    }

    let mut restored = leave(Some((Void, None)), (TargetState::Owed, None));
    for (made, verdict) in [
        (Some(true), ended()),
        (Some(false), failed(ENDED)),
        (None, failed(ENDED)),
    ] {
        restored.head.end.as_mut().unwrap().made = made;
        assert_eq!(judge(&row, Some(&restored)), verdict, "{made:?}");
    }

    let mut of_no_zone = leave(Some((Applied, None)), done);
    of_no_zone.targets[0].target.zone_id = None;
    assert_eq!(judge(&row, Some(&of_no_zone)), ended());

    let whole = leave(Some((Applied, None)), done);
    let mut others = vec![
        asked(&wire("other.test"), OverrideWay::Leave),
        asked(&wire(APEX), OverrideWay::Serve),
        asked(&wire(APEX), OverrideWay::Delete),
        row.clone(),
        row.clone(),
    ];
    others[3].audit = [8; 16];
    others[4].command = CommandId::new("another").unwrap();
    for other in &others {
        assert_eq!(
            judge(other, Some(&whole)),
            failed(&not_carried_out(other)),
            "{other:?}"
        );
    }
    assert_eq!(judge(&row, None), failed(&not_carried_out(&row)));
}

/// A start with no override writes no row of the witness for it.
/// Break: the proof runs for each zone.
#[test]
fn a_start_with_no_override_proves_nothing() {
    let fixture = Fixture::new();
    let before = fixture.row();
    drop(fixture.start().unwrap());
    assert_eq!(fixture.row(), before);
}
