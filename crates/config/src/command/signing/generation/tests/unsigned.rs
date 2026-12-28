//! A zone with a journal whose signing ends: transactions of the server bring its serial past each
//! signed one, before its row moves, and its next writer goes on from the last of them.

use state::SigningDecision;
use zone::journal::Kind;
use zone_store::journal::{FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, KEEP_NEXT_TAIL, TEAR_NEXT_APPEND};

use super::faults::{held, let_proofs, stop_proofs};
use super::keys::Store;
use super::keys::leaves::{Permitted, facts, plain_serial};
use super::starts::pass;
use super::thaws::{Frozen, freeze, thaw, try_freeze};
use super::*;
use crate::command::signing::run::hooks::at_each_read;
use crate::command::signing::start::STOP_FILES;
use crate::command::signing::start::tests::{NO_ROOM_TABLE, TAKES_NONE};
use crate::command::signing::walk::other_frames::hooks::{Fails, at_each_end};
use crate::command::signing::walk::tests::UNREAD;
use crate::command::{Thaw, ThawSerial};

/// The `zone.toml` of the zone once its signing ends, with a policy for updates.
pub(super) const OPEN: &str = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n\
                    [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"example.test\", \
                    \"*.example.test\"]\ntypes = [\"*\"]\n";

/// A signed zone whose journal has an update from before its signing.
struct Marked {
    disk: Disk,
    keys: Store,
    /// The last serial that it served signed.
    serial: u32,
}

impl Marked {
    fn new() -> Self {
        Self::with(&signed_for(14))
    }

    /// The zone with the settings `signs` after its first update.
    fn with(signs: &str) -> Self {
        let disk = Disk::new();
        let server = disk.start(T0);
        server.save("open", replace(META, OPEN)).unwrap();
        server.update_own("first", 20).unwrap();
        server.save("policy", replace(META, signs)).unwrap();
        let serial = server.serves().unwrap();
        drop(server);
        let keys = Store::of(&disk);
        Self { disk, keys, serial }
    }

    fn start(&self) -> Server {
        let keys = self.keys.clone();
        self.disk.start_with(Clock::Synchronized, T0, keys)
    }

    fn journal(&self) -> Vec<u8> {
        let zone = state_root(&self.disk.dir).join("zones/example-test");
        std::fs::read(zone.join(zone_store::journal::FILE)).unwrap()
    }

    fn frames(&self) -> Vec<Kind> {
        let reading = zone::journal::outline(&self.journal()).unwrap();
        assert_eq!(reading.end, zone::journal::End::Whole);
        reading.frames.iter().map(|frame| frame.kind).collect()
    }

    /// The zone serves the serial after `self.serial` with no signature, and its row says it.
    fn has_left(&self, server: &Server, case: &str) {
        assert_eq!(plain_serial(server), Ok(self.serial + 1), "{case}");
        assert_eq!(
            self.disk.row(APEX).serial.value(),
            self.serial + 1,
            "{case}"
        );
        let facts = facts(&self.disk);
        assert!(facts.served_signed.is_empty(), "{case}");
        assert!(facts.targets.is_empty(), "{case}: {:?}", facts.targets);
        assert!(!self.disk.is_open(), "{case}");
        assert_eq!(self.disk.files(), (false, false), "{case}");
        assert!(held(server).is_empty(), "{case}");
        assert_eq!(server.state("leave"), CommandState::Activated, "{case}");
        assert!(
            server
                .live
                .snapshot()
                .zones
                .iter()
                .all(|zone| zone.stopped().is_none())
        );
    }
}

impl Server {
    /// An update of `example.test`.
    pub(super) fn update_own(&self, name: &str, host: u8) -> Result<(), UpdateFailed> {
        let mut octets = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        octets.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        octets.extend_from_slice(b"\x01u\x07example\x04test\x00");
        octets.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, host]);
        let update = dns_proto::Update::parse(&octets).unwrap().into_owned();
        let update = command_in("example", name, update);
        let made = self.manager.zones().submit_update(update, at(30));
        made.map(|_| ())
    }
}

/// A start stops a signed zone, because a change of its signing is open, and a pass ends both. The start
/// read the whole journal of the zone, so an update is taken then.
/// Break: the place in the journal is not settled for as long as the process runs.
#[test]
fn an_update_follows_a_stop_for_the_signing_alone() {
    for is_after in [false, true] {
        let marked = Marked::with(&format!(
            "{OPEN}[signing]\nenabled = true\nsignature_days = 14\n"
        ));
        let server = marked.disk.start(T0);
        server.update_own("signed", 21).unwrap();
        match is_after {
            false => stop_proofs(&marked.disk, None),
            true => BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
            }),
        }
        let days = format!("{OPEN}[signing]\nenabled = true\nsignature_days = 20\n");
        let refused = server.save("days", replace(META, &days)).unwrap_err();
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        assert!(matches!(refused, CommandError::NotSettled { .. }));
        drop(server);
        match is_after {
            false => let_proofs(&marked.disk),
            true => fail_pointer_sync_for_tests(false),
        }
        UNREAD.set(Some((0, 1)));
        let server = marked.disk.start(T0);
        assert!(server.serves().is_err(), "{is_after}");
        server.update_own("stopped", 22).unwrap_err();
        pass(&server, 60);
        assert!(held(&server).is_empty(), "{is_after}");
        let serial = server.serves().unwrap();
        server.update_own("after", 23).unwrap();
        assert!(server.serves().unwrap() > serial, "{is_after}");
        drop(server);
        assert!(
            marked.disk.start(T0).serves().unwrap() > serial,
            "{is_after}"
        );
    }
}

/// A zone whose proof waited for the disk takes each change right after it came back: an update of its
/// journal and a change of its settings. Another zone stays the very zone that it was through that.
/// Breaks: the place in the journal is not settled any more. The try publishes the other zones again.
#[test]
fn each_change_follows_a_zone_that_came_back() {
    let days = |days: u16| format!("{OPEN}[signing]\nenabled = true\nsignature_days = {days}\n");
    let marked = Marked::with(&days(14));
    let server = marked.start();
    server.update_own("signed", 21).unwrap();
    drop(server);
    std::fs::rename(
        marked.disk.path(Which::Committed),
        marked.disk.path(Which::Next),
    )
    .unwrap();
    marked.disk.outside(NO_ROOM_TABLE);
    marked.disk.outside(&format!(
        "CREATE TRIGGER no_proof BEFORE UPDATE ON witness WHEN OLD.name LIKE 'example.test%'
         BEGIN {TAKES_NONE}; END"
    ));
    let row = marked.disk.row(APEX).serial.value();
    let server = marked.start();
    assert_eq!(server.serves(), Err(String::from(STOP_FILES)));
    server.update_own("stopped", 22).unwrap_err();
    server.update("lab", 7).unwrap();
    let lab = || {
        let zones = server.live.snapshot().zones.clone();
        Arc::clone(
            zones
                .at_apex(&dns_proto::Name::from_text("lab.test").unwrap())
                .unwrap(),
        )
    };
    let before = lab();
    let_proofs(&marked.disk);
    server.manager.settle_signing(at(60));
    assert_eq!(server.serves(), Ok(row));
    assert_eq!(marked.disk.files(), (true, false));
    assert!(Arc::ptr_eq(&before, &lab()));
    server.update_own("after", 23).unwrap();
    let serial = server.serves().unwrap();
    assert!(serial > row);
    server.save("days", replace(META, &days(20))).unwrap();
    server.update("lab2", 8).unwrap();
    server.update_own("last", 24).unwrap();
    assert!(server.serves().unwrap() > serial);
    let last = server.serves();
    drop(server);
    assert_eq!(marked.start().serves(), last);
}

/// The end of the signing of a zone with a journal adds a transaction of the server and
/// serves the serial after the last signed one. An update of the zone is taken right after it, and a
/// second one too, and again after a start.
/// Breaks: the new serial goes into the files alone, so the journal does not follow it. The head of the
/// journal stays the one that the generation read.
#[test]
fn a_zone_with_a_journal_moves_by_its_own_transactions() {
    let case = "made";
    let marked = Marked::new();
    let server = marked.start();
    let before = marked.frames().len();
    let _permitted = Permitted::new();
    server.save("leave", replace(META, OPEN)).unwrap();
    assert_eq!(marked.frames().len(), before + 1, "{case}");
    marked.has_left(&server, case);
    server.update_own("u1", 21).unwrap();
    server.update_own("u2", 22).unwrap();
    assert_eq!(plain_serial(&server), Ok(marked.serial + 3), "{case}");
    drop(server);
    let server = marked.start();
    assert_eq!(plain_serial(&server), Ok(marked.serial + 3), "{case}");
    server.update_own("u3", 23).unwrap();
    assert_eq!(plain_serial(&server), Ok(marked.serial + 4), "{case}");
}

/// The append of the transactions fails: with nothing in the journal, with a part of the
/// transaction, and whole with no sync that worked. The row does not move before they are there, and the clients
/// keep the signed version. A pass, a start or two starts give the same end.
/// Breaks: a part of it counts as whole. The whole one with a failed sync is appended again.
/// The stop of a failed append stays after the publication.
#[test]
fn a_cut_of_these_transactions_ends_later() {
    for fault in ["append", "sync", "kept", "torn"] {
        for starts in 0..3 {
            let case = format!("{fault}, {starts}");
            let marked = Marked::new();
            let mut server = marked.start();
            let before = marked.journal();
            let permitted = Permitted::new();
            match fault {
                "append" => FAIL_NEXT_APPEND.set(true),
                "sync" => FAIL_NEXT_SYNC.set(true),
                "torn" => TEAR_NEXT_APPEND.set(true),
                _ => {
                    FAIL_NEXT_SYNC.set(true);
                    KEEP_NEXT_TAIL.set(true);
                }
            }
            let refused = server.save("leave", replace(META, OPEN)).unwrap_err();
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{case}: {refused:?}"
            );
            drop(permitted);
            assert_eq!(server.serves(), Ok(marked.serial), "{case}");
            assert_eq!(
                marked.disk.row(APEX).serial.value(),
                marked.serial,
                "{case}"
            );
            assert!(marked.journal().starts_with(&before), "{case}");
            match starts {
                0 => pass(&server, 40),
                _ => {
                    for _ in 0..starts {
                        drop(server);
                        server = marked.start();
                    }
                }
            }
            marked.has_left(&server, &case);
            server.update_own("u1", 21).unwrap();
            assert_eq!(plain_serial(&server), Ok(marked.serial + 2), "{case}");
            drop(server);
            assert_eq!(
                plain_serial(&marked.start()),
                Ok(marked.serial + 2),
                "{case}"
            );
        }
    }
}

/// A held zone with a journal leaves in the same way, and its hold ends with it.
/// Break: only the row of a zone that serves is moved.
#[test]
fn a_zone_of_a_held_name_takes_the_same_transactions() {
    let frozen = Frozen::with_keys(super::thaws::Is::Held, true);
    let keys = Store::of(&frozen.disk);
    let start = || {
        frozen
            .disk
            .start_with(Clock::Synchronized, T0, keys.clone())
    };
    let server = start();
    assert!(matches!(
        thaw(&server, "thaw", ThawSerial::AsWritten),
        Ok(Thaw::Made(_))
    ));
    let signed = frozen.disk.row(APEX).serial.value();
    let _permitted = Permitted::new();
    server.save("leave", replace(META, OPEN)).unwrap();
    let served = plain_serial(&server).unwrap();
    assert!(served > signed, "{served}, {signed}");
    assert!(facts(&frozen.disk).holds.is_empty());
    assert!(frozen.frames().len() <= 3);
    server.update_own("u1", 21).unwrap();
    drop(server);
    assert_eq!(plain_serial(&start()), Ok(served + 1));
}

/// Where the transactions of another writer stand in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the place of the one of the change.
    First,
    /// After the one of the change.
    After,
}

/// What another writer put there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Other {
    /// So many changes, each one serial further.
    Changes(u32),
    /// A change that passes each signed serial.
    Ahead,
    Freeze,
}

/// A change that is decided and made, and whose transaction is not known to be in the journal.
struct Cut {
    marked: Marked,
    /// The zone at the end of the journal before the change.
    source: zone::Zone,
    /// The length of the journal before the change.
    before: usize,
}

impl Cut {
    /// The server and its change that waits. The journal has the transaction of the change after the
    /// cut only for [`Place::After`].
    fn new(place: Place) -> (Self, Server) {
        let marked = Marked::new();
        let server = marked.start();
        let before = marked.journal().len();
        let zones = server.live.snapshot().zones.clone();
        let own = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        let source = zone::Zone::clone(own);
        let permitted = Permitted::new();
        match place {
            Place::After => {
                FAIL_NEXT_SYNC.set(true);
                KEEP_NEXT_TAIL.set(true);
            }
            Place::First => FAIL_NEXT_APPEND.set(true),
        }
        server.save("leave", replace(META, OPEN)).unwrap_err();
        drop(permitted);
        assert_eq!(
            marked.journal().len() > before,
            place == Place::After,
            "{place:?}"
        );
        let cut = Self {
            marked,
            source,
            before,
        };
        (cut, server)
    }

    /// Add what `other` names to the end of the journal, and give the serial after it.
    fn adds(&self, other: Other) -> u32 {
        let mut octets = self.marked.journal();
        let decoded = zone::journal::decode(&octets).unwrap();
        let before = zone::journal::outline(&octets[..self.before]).unwrap();
        let (mut sequence, mut zone) = (before.sequence(), self.source.clone());
        for (_, transaction) in decoded.frames() {
            if transaction.sequence > sequence {
                zone = zone.replay(transaction).unwrap();
                sequence = transaction.sequence;
            }
        }
        let (count, by) = match other {
            Other::Changes(count) => (count, 1),
            Other::Ahead => (1, 100),
            Other::Freeze => {
                let serial = zone.soa().serial;
                let freeze = zone::journal::Transaction::freeze(sequence + 1, serial, 9, [9; 16]);
                freeze.write(&mut octets).unwrap();
                (0, 0)
            }
        };
        for _ in 0..count {
            let serial = zone.soa().serial;
            let plan = zone::MovePlan::new(serial, serial.plus(by)).unwrap();
            for step in zone.serial_steps(&plan) {
                sequence += 1;
                let serials = (step.before, step.after);
                let change = &step.change;
                let made =
                    zone::journal::Transaction::change(sequence, serials, 9, [9; 16], change);
                let made = made.unwrap();
                made.write(&mut octets).unwrap();
                zone = zone.replay(&made).unwrap();
            }
        }
        self.marked.put(&octets);
        zone.soa().serial.value()
    }

    /// The serial that the zone serves once the change went on after the serial `other`.
    fn serves(&self, other: u32) -> u32 {
        other.max(self.marked.serial + 1)
    }

    /// Nothing of the change moved: the zone gives no answer, its row stays, and the others serve.
    fn waits(&self, server: &Server, case: &str) {
        assert!(plain_serial(server).is_err(), "{case}");
        let row = self.marked.disk.row(APEX).serial.value();
        assert_eq!(row, self.marked.serial, "{case}");
        assert!(self.marked.disk.is_open(), "{case}");
        assert!(!held(server).is_empty(), "{case}");
        assert!(server.has_lab(), "{case}");
    }

    /// The change is made and the zone serves `serial` with no signature, now and after one more start,
    /// which writes nothing to the journal.
    fn has_left_at(&self, server: Server, serial: u32, case: &str) -> Server {
        let is_there = |server: &Server| {
            assert_eq!(plain_serial(server), Ok(serial), "{case}");
            let row = self.marked.disk.row(APEX).serial.value();
            assert_eq!(row, serial, "{case}");
            assert!(!self.marked.disk.is_open(), "{case}");
            assert!(facts(&self.marked.disk).served_signed.is_empty(), "{case}");
            assert_eq!(server.state("leave"), CommandState::Activated, "{case}");
        };
        is_there(&server);
        let journal = self.marked.journal();
        drop(server);
        let server = self.marked.start();
        is_there(&server);
        assert!(self.marked.journal() == journal, "{case}");
        server
    }
}

impl Marked {
    fn put(&self, octets: &[u8]) {
        let zone = state_root(&self.disk.dir).join("zones/example-test");
        std::fs::write(zone.join(zone_store::journal::FILE), octets).unwrap();
    }

    fn decision(&self) -> Option<SigningDecision> {
        let store = state::testing::witness(&state_root(&self.disk.dir)).unwrap();
        store.decision(&CommandId::new("leave").unwrap()).unwrap()
    }
}

/// Another writer puts transactions in the place of the one of the change, or after it. Nothing of them
/// is taken away: the change goes on after them and ends by itself, in the running server and at a
/// start. The next update follows, and one more start gives the same serial.
/// Breaks: the change waits for a person. The end of the journal is not named where no transaction
/// follows. The clients get the set of the save.
#[test]
fn a_change_goes_on_after_the_transactions_of_another_writer() {
    for place in [Place::First, Place::After] {
        for other in [Other::Changes(1), Other::Changes(3), Other::Ahead] {
            for starts in [0, 1] {
                let case = format!("{place:?} {other:?} {starts}");
                let (cut, mut server) = Cut::new(place);
                let serial = cut.serves(cut.adds(other));
                let journal = cut.marked.journal();
                if starts == 0 {
                    pass(&server, 40);
                    assert_eq!(plain_serial(&server), Ok(serial), "{case}");
                    server.update_own("u0", 24).unwrap();
                    assert_eq!(plain_serial(&server), Ok(serial + 1), "{case}");
                    drop(server);
                    server = cut.marked.start();
                    assert_eq!(plain_serial(&server), Ok(serial + 1), "{case}");
                } else {
                    drop(server);
                    server = cut.has_left_at(cut.marked.start(), serial, &case);
                }
                assert!(cut.marked.journal().starts_with(&journal), "{case}");
                server.update_own("u1", 21).unwrap();
            }
        }
    }
}

/// The other writer stopped in the middle of its second transaction. The whole one stands, the part goes
/// at the append as at each start, and the change goes on after the whole one.
/// Break: the part counts as damage.
#[test]
fn a_part_of_a_transaction_of_another_writer_goes() {
    for place in [Place::First, Place::After] {
        let case = format!("{place:?}");
        let (cut, server) = Cut::new(place);
        drop(server);
        let serial = cut.serves(cut.adds(Other::Changes(1)));
        let whole = cut.marked.journal();
        cut.adds(Other::Changes(1));
        let part = cut.marked.journal();
        cut.marked.put(&part[..part.len() - 3]);
        let server = cut.has_left_at(cut.marked.start(), serial, &case);
        let journal = cut.marked.journal();
        assert!(journal.starts_with(&whole), "{case}");
        assert_eq!(journal == whole, place == Place::After, "{case}");
        server.update_own("u1", 21).unwrap();
    }
}

/// The journal ends in a freeze of another writer. A zone whose serial is past the signed one goes on
/// frozen. One whose serial has to move stays as it is, because no transaction follows a freeze.
/// An edit of its files waits for the thaw, also before a restart.
/// Breaks: the served zone is not frozen. A transaction goes in after the freeze. The freeze is in the
/// zone alone, and not where a writer of the files asks.
#[test]
fn a_freeze_of_another_writer_stands() {
    for starts in [0, 1] {
        for place in [Place::First, Place::After] {
            let case = format!("{place:?} {starts}");
            let (cut, mut server) = Cut::new(place);
            let serial = cut.adds(Other::Freeze);
            let journal = cut.marked.journal();
            let decision = cut.marked.decision();
            for _ in 0..2 {
                if starts == 0 {
                    pass(&server, 40);
                } else {
                    drop(server);
                    server = cut.marked.start();
                }
            }
            if place == Place::First {
                cut.waits(&server, &case);
                assert_eq!(cut.marked.decision(), decision, "{case}");
            } else {
                for start in ["now", "again"] {
                    let held = server.manager.files_held(&id());
                    let is_frozen =
                        matches!(held, crate::command::zone_files::freeze::Held::Frozen(_));
                    assert!(is_frozen, "{case} {start}: {held:?}");
                    let edit = server.edit(&format!("edit-{start}"), serial + 9, 9);
                    let says = edit.unwrap_err().to_string();
                    assert!(says.contains("tadoru zone thaw"), "{case}: {says}");
                    let zones = server.live.snapshot().zones.clone();
                    let own = zones.iter().find(|zone| *zone.id() == id()).unwrap();
                    assert!(own.frozen().is_some(), "{case} {start}");
                    assert!(server.update_own(start, 21).is_err(), "{case} {start}");
                    server = cut.has_left_at(server, serial, &case);
                }
            }
            assert!(cut.marked.journal() == journal, "{case}");
        }
    }
}

/// A journal that does not stand by itself is never taken, because the next start would refuse it: one
/// with another id, one with a base past the marks of the revision, a damaged one, and none. The record
/// of the change stays as it is, and the journal that a person puts back ends the change.
/// Break: the marks of the revision are not asked.
#[test]
fn a_journal_that_no_mark_reaches_is_not_taken() {
    for case in ["another id", "base", "damaged", "gone"] {
        let (cut, server) = Cut::new(Place::First);
        drop(server);
        let good = cut.marked.journal();
        let mut header = zone::journal::outline(&good).unwrap().header;
        let mut start = Vec::new();
        header.write(&mut start);
        cut.adds(Other::Changes(1));
        let mut octets = cut.marked.journal();
        match case {
            "another id" => {
                header.id = zone::journal::JournalId::new([7; 16]);
                let frames = octets.split_off(start.len());
                octets.clear();
                header.write(&mut octets);
                octets.extend(frames);
            }
            "base" => {
                (header.base, header.base_checksum) = (50, [3; 32]);
                octets.clear();
                header.write(&mut octets);
                let serial = cut.source.soa().serial;
                let freeze = zone::journal::Transaction::freeze(51, serial, 9, [9; 16]);
                freeze.write(&mut octets).unwrap();
            }
            _ => {
                let last = octets.len() - 1;
                octets[last] ^= 0x40;
            }
        }
        cut.marked.put(&octets);
        if case == "gone" {
            let zone = state_root(&cut.marked.disk.dir).join("zones/example-test");
            std::fs::remove_file(zone.join(zone_store::journal::FILE)).unwrap();
        }
        let decision = cut.marked.decision();
        for _ in 0..2 {
            let server = cut.marked.start();
            cut.waits(&server, case);
            assert_eq!(cut.marked.decision(), decision, "{case}");
        }
        cut.marked.put(&good);
        let server = cut.marked.start();
        cut.has_left_at(server, cut.marked.serial + 1, case);
    }
}

/// A stop at each step of the turn that goes on after other transactions: before the store takes the new
/// end, after that, and in the middle of the append. Another writer can also add one more between two
/// tries. The next start ends the change, and one more gives the same serial.
/// Breaks: the append comes before the write of the store. A write that failed tells a person to put the
/// journal back.
#[test]
fn each_cut_of_the_turn_after_others_ends_later() {
    for case in ["store", "append", "part", "more"] {
        let (cut, server) = Cut::new(Place::First);
        drop(server);
        let mut serial = cut.adds(Other::Changes(1));
        let journal = cut.marked.journal();
        let first = cut.marked.decision();
        match case {
            "store" => cut.marked.disk.outside(
                "CREATE TRIGGER no_end BEFORE UPDATE OF source ON signing_targets
                 BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
            ),
            _ => FAIL_NEXT_APPEND.set(true),
        }
        let mut server = None;
        let log = crate::testing::logged(|| server = Some(cut.marked.start()));
        let server = server.unwrap();
        cut.waits(&server, case);
        drop(server);
        if case == "store" {
            assert!(log.contains("the disk takes no write"), "{log}");
            assert!(!log.contains("updates.jnl"), "{log}");
        }
        assert_eq!(cut.marked.decision() == first, case == "store", "{case}");
        assert!(cut.marked.journal() == journal, "{case}");
        match case {
            "store" => cut.marked.disk.outside("DROP TRIGGER no_end"),
            "more" => serial = cut.adds(Other::Changes(1)),
            // A start takes a part away before it ends, so a power cut in the append is made by hand.
            "part" => {
                cut.adds(Other::Changes(1));
                let part = cut.marked.journal();
                cut.marked.put(&part[..part.len() - 3]);
            }
            _ => {}
        }
        let server = cut.has_left_at(cut.marked.start(), cut.serves(serial), case);
        assert!(cut.marked.journal().starts_with(&journal), "{case}");
        server.update_own("u1", 21).unwrap();
    }
}

/// The second try of the write of the new end stands in the store and its sync fails. Nothing goes into
/// the journal then, because a power cut can take that end back. The next pass appends only after a write
/// that worked.
/// Breaks: the same pass appends by what the store shows. The next pass does not prove the rows first.
#[test]
fn an_end_that_is_not_known_to_stand_gets_no_transaction() {
    let (cut, server) = Cut::new(Place::First);
    let cut = std::rc::Rc::new(cut);
    let serial = cut.adds(Other::Changes(1));
    let (journal, first) = (cut.marked.journal(), cut.marked.decision());
    let (own, mut is_second) = (std::rc::Rc::clone(&cut), false);
    at_each_end(Some(Box::new(move || {
        if !std::mem::replace(&mut is_second, true) {
            return Fails::Whole;
        }
        // One pass can walk twice, so each later proof of a row fails from here on.
        stop_proofs(&own.marked.disk, None);
        Fails::AfterCommit
    })));
    pass(&server, 40);
    at_each_end(None);
    assert_ne!(cut.marked.decision(), first, "the store shows the new end");
    for offset in [41, 42] {
        assert!(cut.marked.journal() == journal, "{offset}");
        cut.waits(&server, "no write is known to stand");
        pass(&server, offset);
    }
    assert!(cut.marked.journal() == journal);
    let_proofs(&cut.marked.disk);
    pass(&server, 43);
    let server = cut.has_left_at(server, cut.serves(serial), "a write worked");
    assert_eq!(cut.marked.decision(), None);
    server.update_own("u1", 21).unwrap();
}

/// One more transaction of another writer comes after the last proof and before the read for the
/// clients. They get nothing that the row does not have: the zone stops, and the next start serves it.
/// Break: the records of that read are published beside the row and the end of before.
#[test]
fn a_transaction_after_the_last_proof_is_not_served() {
    let (cut, server) = Cut::new(Place::First);
    let cut = std::rc::Rc::new(cut);
    let serial = cut.serves(cut.adds(Other::Changes(1)));
    let (own, last) = (
        std::rc::Rc::clone(&cut),
        std::rc::Rc::new(std::cell::Cell::new(0)),
    );
    let set = std::rc::Rc::clone(&last);
    at_each_read(move |name| {
        if name == "again" && set.get() == 0 {
            set.set(own.adds(Other::Changes(1)));
        }
    });
    pass(&server, 40);
    at_each_read(|_| {});
    let why = plain_serial(&server).unwrap_err();
    assert!(why.contains("its journal changed after its proof"), "{why}");
    assert_eq!(cut.marked.disk.row(APEX).serial.value(), serial);
    assert!(last.get() > serial);
    assert!(server.has_lab());
    drop(server);
    assert_eq!(plain_serial(&cut.marked.start()), Ok(last.get()));
}

/// A sync of the directory of the journal fails after the last proof. The publication only reads the
/// journal, so the zone serves.
/// Break: the read for the clients syncs the directory.
#[test]
fn a_sync_that_fails_after_the_last_proof_stops_no_zone() {
    use zone_store::journal::DIRECTORY_IS_GONE;
    let (cut, server) = Cut::new(Place::First);
    let serial = cut.adds(Other::Changes(1));
    let is_asked = std::rc::Rc::new(std::cell::Cell::new(false));
    let set = std::rc::Rc::clone(&is_asked);
    at_each_read(move |name| {
        if name == "again" {
            set.set(true);
            DIRECTORY_IS_GONE.set(true);
        }
    });
    pass(&server, 40);
    at_each_read(|_| {});
    DIRECTORY_IS_GONE.set(false);
    assert!(is_asked.get());
    assert_eq!(plain_serial(&server), Ok(cut.serves(serial)));
}

/// The last transaction, a freeze, gets another time after the last proof. Its place and the records of
/// the zone are the same, and the frame is not the one of the target. The zone stops, and the next start
/// serves it.
/// Break: the place of the last frame is compared, and not its checksum.
#[test]
fn a_last_frame_with_another_checksum_is_not_served() {
    let (cut, server) = Cut::new(Place::After);
    let serial = cut.adds(Other::Freeze);
    let octets = cut.marked.journal();
    let reading = zone::journal::outline(&octets).unwrap();
    let last = reading.frames.last().unwrap().sequence;
    let own = std::rc::Rc::new(cut);
    let cut = std::rc::Rc::clone(&own);
    let is_done = std::rc::Rc::new(std::cell::Cell::new(false));
    let set = std::rc::Rc::clone(&is_done);
    at_each_read(move |name| {
        if name != "again" || set.replace(true) {
            return;
        }
        let octets = own.marked.journal();
        let mut start = Vec::new();
        let zone = dns_proto::Serial::new(serial);
        let freeze = |time| zone::journal::Transaction::freeze(last, zone, time, [9; 16]);
        freeze(9).write(&mut start).unwrap();
        assert!(octets.ends_with(&start));
        let mut octets = octets[..octets.len() - start.len()].to_vec();
        freeze(10).write(&mut octets).unwrap();
        own.marked.put(&octets);
    });
    pass(&server, 40);
    at_each_read(|_| {});
    assert!(is_done.get());
    let why = plain_serial(&server).unwrap_err();
    assert!(why.contains("its journal changed after its proof"), "{why}");
    assert!(server.has_lab());
    drop(server);
    assert_eq!(plain_serial(&cut.marked.start()), Ok(serial));
}

/// The first read of the journal in a walk fails, and each later one works. Nothing was compared, so this
/// pass writes no transaction and tells nobody to put the journal back. The next one ends the change.
/// Break: a read that failed counts as a journal with no other transactions.
#[test]
fn a_first_read_that_fails_waits_for_the_next_pass() {
    use std::os::unix::fs::PermissionsExt;
    for others in [0, 1] {
        let (cut, server) = Cut::new(Place::First);
        let serial = cut.adds(Other::Changes(others));
        let (journal, first) = (cut.marked.journal(), cut.marked.decision());
        let zone = state_root(&cut.marked.disk.dir).join("zones/example-test");
        let file = zone.join(zone_store::journal::FILE);
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&file, mode(0o000)).unwrap();
        let is_read = std::fs::read(&file).is_ok();
        std::fs::set_permissions(&file, mode(0o600)).unwrap();
        if is_read {
            // A user that the mode does not stop, such as root, cannot run this test.
            return;
        }
        let is_there = std::rc::Rc::new(std::cell::Cell::new(false));
        let set = std::rc::Rc::clone(&is_there);
        at_each_read(move |name| {
            let mode = match name {
                "others" => 0o000,
                "compared" => 0o600,
                _ => return,
            };
            set.set(true);
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        });
        let log = crate::testing::logged(|| pass(&server, 40));
        at_each_read(|_| {});
        assert!(is_there.get(), "{others}");
        cut.waits(&server, "the read failed");
        assert!(cut.marked.journal() == journal, "{others}");
        assert_eq!(cut.marked.decision(), first, "{others}");
        assert!(!log.contains("put the journal"), "{log}");
        assert!(!log.contains("restore an archive"), "{log}");
        pass(&server, 41);
        let serial = cut.serves(serial);
        cut.has_left_at(server, serial, "the next pass");
    }
}

/// Two zones whose journals took other transactions, where a mail host of the first is an alias until
/// the second one changes it. They go into the set together.
/// Break: each zone goes into the set alone, so the first one stops.
#[test]
fn zones_that_were_read_again_are_checked_as_one_set() {
    let lab = records_at("lab.test", 1, 8) + "mail IN CNAME ns\n";
    let disk = Disk::with(&[("zones/lab-test/records.zone", &lab)]);
    let server = disk.start(T0);
    server.save("open", replace(META, OPEN)).unwrap();
    let before = settings::Snapshot::clone(&server.live.snapshot());
    let send = |label: &str, count: u8, records: &[u8]| {
        let mut octets = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, count, 0, 0];
        let zone = [
            &[u8::try_from(label.len()).unwrap()],
            label.as_bytes(),
            b"\x04test\x00",
        ];
        octets.extend(zone.concat());
        octets.extend_from_slice(&[0, 6, 0, 1]);
        octets.extend_from_slice(records);
        let update = dns_proto::Update::parse(&octets).unwrap().into_owned();
        let update = command_in(label, &format!("u-{label}"), update);
        server
            .manager
            .zones()
            .submit_update(update, at(30))
            .unwrap();
    };
    let mail = b"\x04mail\x03lab\x04test\x00";
    // The alias goes, and an address comes.
    let gone = [&mail[..], &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0]].concat();
    let host = [&mail[..], &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25]].concat();
    send("lab", 2, &[gone, host].concat());
    let exchange = [&[0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 17, 0, 10][..], mail].concat();
    send(
        "example",
        1,
        &[b"\x07example\x04test\x00", &exchange[..]].concat(),
    );

    let now = server.live.snapshot();
    let zone = |name: &str| {
        now.zones
            .iter()
            .find(|zone| zone.id().as_str() == name)
            .unwrap()
    };
    let target = |zone: &Zone| SigningTarget {
        rollover: None,
        apex: apex_key(zone.apex()),
        zone_id: Some(zone.id().as_str().to_owned()),
        base: None,
        row: TargetRow::Stays,
        fact: SignedFact::End,
        ends_hold: None,
        source: Some(zone.source_digest().octets()),
        key_before: None,
        key_after: None,
        frames: None,
        end: None,
        permission: None,
        retired_name: None,
        key_note: None,
    };
    let (own, lab) = (zone("example-test"), zone("lab-test"));
    let targets = [target(own), target(lab)];
    let running = server.manager.generations.current().unwrap().unwrap();
    let mut flipped = Flipped {
        generation: server
            .manager
            .recorded_generation(running)
            .unwrap()
            .unwrap(),
        snapshot: before,
        replay: GenerationReplay::default(),
        gate: GenerationGate::default(),
        moved_serials: Vec::new(),
        compared: None,
        fresh: Vec::new(),
    };
    server.manager.locked_for_tests(|locked| {
        let moved = vec![
            (own.id().clone(), &targets[0]),
            (lab.id().clone(), &targets[1]),
        ];
        locked.takes_the_sources(&mut flipped, moved);
    });
    for zone in [own, lab] {
        let taken = flipped
            .snapshot
            .zones
            .iter()
            .find(|one| one.id() == zone.id());
        let taken = taken.unwrap();
        assert_eq!(taken.stopped(), None, "{}", zone.id());
        assert_eq!(taken.source_digest(), zone.source_digest(), "{}", zone.id());
        assert_eq!(
            server
                .manager
                .locked_for_tests(|locked| locked.head(zone.id())),
            flipped.replay.head_of(zone.id())
        );
    }
}

/// A zone that is frozen cannot leave, because it has no answer with no signature.
/// Break: the freeze is not asked for.
#[test]
fn a_frozen_zone_does_not_leave() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    freeze(&server);
    let _permitted = Permitted::new();
    let refused = server.save("leave", replace(META, OPEN)).unwrap_err();
    let says = refused.to_string();
    assert!(says.contains("tadoru zone thaw example-test"), "{says}");
    assert_eq!(server.serves(), Ok(serial));
}

/// A freeze while an end of the signing is open is refused, and it leaves no frame, no entry and no
/// command. Once the change is at its end, the same freeze is made. The second zone has no change in its
/// journal, so its freeze makes no checkpoint, which is a generation with a gate of its own.
/// Break: neither the open change nor its row in the ledger refuses the freeze.
#[test]
fn a_freeze_waits_for_an_open_end_of_the_signing() {
    let is_refused = |server: &Server| {
        let refused = try_freeze(server, "freeze").unwrap_err();
        assert!(
            matches!(refused, CommandError::NotSettled { .. }),
            "{refused:?}"
        );
        let manager = &server.manager;
        assert!(manager.locked_for_tests(|locked| locked.unsettled().of(&id()).is_none()));
        let name = CommandId::new("freeze").unwrap();
        assert!(manager.control.get(&name).unwrap().is_none());
    };
    let marked = Marked::new();
    let server = marked.start();
    let before = marked.journal();
    let permitted = Permitted::new();
    stop_proofs(&marked.disk, None);
    server.save("leave", replace(META, OPEN)).unwrap_err();
    is_refused(&server);
    assert!(marked.journal() == before);

    let_proofs(&marked.disk);
    pass(&server, 40);
    marked.has_left(&server, "after");
    freeze(&server);
    assert_eq!(marked.frames().last(), Some(&Kind::Freeze));
    assert_eq!(plain_serial(&server), Ok(marked.serial + 1));

    let (disk, _) = Disk::signed();
    let keys = Store::of(&disk);
    let server = disk.start_with(Clock::Synchronized, T0, keys);
    stop_proofs(&disk, None);
    server.save("leave", replace(META, OPEN)).unwrap_err();
    drop(permitted);
    is_refused(&server);
}
