//! A zone with a journal whose signing ends: transactions of the server bring its serial past each
//! signed one, before its row moves, and its next writer goes on from the last of them.

use zone::journal::Kind;
use zone_store::journal::{FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, KEEP_NEXT_TAIL, TEAR_NEXT_APPEND};

use super::faults::{held, let_proofs, stop_proofs};
use super::keys::Store;
use super::keys::leaves::{Permitted, facts, plain_serial};
use super::starts::pass;
use super::thaws::{Frozen, freeze, thaw, try_freeze};
use super::*;
use crate::command::{Thaw, ThawSerial};

/// The `zone.toml` of the zone once its signing ends, with a policy for updates.
const OPEN: &str = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n\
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
        let disk = Disk::new();
        let server = disk.start(T0);
        server.save("open", replace(META, OPEN)).unwrap();
        server.update_own("first", 20).unwrap();
        let policy = replace(META, &signed_for(14));
        server.save("policy", policy).unwrap();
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
    fn update_own(&self, name: &str, host: u8) -> Result<(), UpdateFailed> {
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

/// Another writer puts a whole transaction in the place of the ones of the change, or after them. The
/// change is not taken back and not ended by a guess: the zone gives no answer, its row stays, and the
/// other zones serve.
/// Breaks: the journal is compared only up to the last transaction of the change. The transaction of
/// the other writer is cut away.
#[test]
fn a_transaction_of_another_writer_keeps_the_change_open() {
    for is_after in [false, true] {
        let case = format!("{is_after}");
        let marked = Marked::new();
        let server = marked.start();
        let permitted = Permitted::new();
        match is_after {
            true => {
                FAIL_NEXT_SYNC.set(true);
                KEEP_NEXT_TAIL.set(true);
            }
            false => FAIL_NEXT_APPEND.set(true),
        }
        server.save("leave", replace(META, OPEN)).unwrap_err();
        drop(permitted);
        let revision = server.manager.generations.current().unwrap().unwrap();
        drop(server);
        let zone = state_root(&marked.disk.dir).join("zones/example-test");
        let octets = foreign(&marked.journal());
        std::fs::write(zone.join(zone_store::journal::FILE), &octets).unwrap();
        for _ in 0..2 {
            let server = marked.start();
            assert!(plain_serial(&server).is_err(), "{case}");
            assert_eq!(
                marked.disk.row(APEX).serial.value(),
                marked.serial,
                "{case}"
            );
            assert_eq!(
                server.manager.generations.current().unwrap(),
                Some(revision),
                "{case}"
            );
            assert!(marked.disk.is_open(), "{case}");
            assert!(!held(&server).is_empty(), "{case}");
            assert!(server.has_lab(), "{case}");
            assert!(marked.journal() == octets, "{case}");
        }
    }
}

/// `journal` with one more whole transaction of another writer: a freeze at its serial.
fn foreign(journal: &[u8]) -> Vec<u8> {
    let decoded = zone::journal::decode(journal).unwrap();
    let (_, last) = decoded.frames().last().unwrap();
    let next = last.sequence + 1;
    let freeze = zone::journal::Transaction::freeze(next, last.serial_after, last.time, [9; 16]);
    let mut octets = journal.to_vec();
    freeze.write(&mut octets).unwrap();
    octets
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
/// command. Once the change is at its end, the same freeze is made.
/// Break: a freeze does not ask for an open change.
#[test]
fn a_freeze_waits_for_an_open_end_of_the_signing() {
    let marked = Marked::new();
    let server = marked.start();
    let before = marked.journal();
    let permitted = Permitted::new();
    stop_proofs(&marked.disk, None);
    server.save("leave", replace(META, OPEN)).unwrap_err();
    drop(permitted);
    let refused = try_freeze(&server, "freeze").unwrap_err();
    assert!(
        matches!(refused, CommandError::NotSettled { .. }),
        "{refused:?}"
    );
    assert!(marked.journal() == before);
    let manager = &server.manager;
    assert!(manager.locked_for_tests(|locked| locked.unsettled().of(&id()).is_none()));
    let name = CommandId::new("freeze").unwrap();
    assert!(manager.control.get(&name).unwrap().is_none());

    let_proofs(&marked.disk);
    pass(&server, 40);
    marked.has_left(&server, "after");
    freeze(&server);
    assert_eq!(marked.frames().last(), Some(&Kind::Freeze));
    assert_eq!(plain_serial(&server), Ok(marked.serial + 1));
}
