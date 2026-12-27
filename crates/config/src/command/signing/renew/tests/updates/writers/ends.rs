//! The end of a write that the ledger did not take, and what stands between a row and its frame.

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::command::journal::record_submit::tests::change_that_unwinds;
use crate::command::signing::write::hooks::at;

const LATER: UnixSeconds = UnixSeconds::new(NOW + 81);

/// How a write comes to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    Served,
    /// The frame is not on the disk.
    Unwritten,
}

use Ends::{Served, Unwritten};

impl Ends {
    fn state(self) -> &'static str {
        match self {
            Served => "activated",
            Unwritten => "failed",
        }
    }
}

impl Updated {
    /// Make the next write leave open whether the zone has it.
    fn leaves_open(&self, fixture: &Fixture, ends: Ends) {
        match ends {
            Served => {
                let root = fixture.root();
                at(Step::Frame, move || in_state(&root, NO_ROW));
            }
            Unwritten => {
                FAIL_NEXT_SYNC.set(true);
                RETRACT_FAILS_AT.set(Some(0));
            }
        }
    }

    /// End what [`Self::leaves_open`] did.
    fn ends_open(&self, fixture: &Fixture, ends: Ends) {
        RETRACT_FAILS_AT.set(None);
        if ends == Served {
            state(fixture, "DROP TRIGGER no_row");
        }
    }

    fn is_open(&self) -> bool {
        self.run.manager.zones().signing().is_open()
    }

    /// One run of the timer of each minute.
    fn minute(&self) {
        self.run.manager.zones().signing().settle_open(LATER);
    }

    fn tag(&self) -> String {
        let view = self.run.manager.zones().zone_view().unwrap();
        format!("\"{}\"", view.records_version(&id()).unwrap())
    }

    fn saves(&self, name: &str, path: &str, content: &str) -> bool {
        let edit = crate::command::tests::command(name, replace(path, content));
        self.run.manager.submit(edit, LATER).is_ok()
    }
}

/// A write that a later turn ends, under a ledger that takes no end of it. The turn that ends the
/// write does not write behind it, and neither does the next one.
/// Breaks: the barrier does not ask again after the open work. The end of a command goes with its
/// frame.
#[test]
fn a_late_end_that_the_ledger_does_not_take_bars_the_next_write() {
    for writer in WRITERS {
        for ends in [Served, Unwritten] {
            let says = (writer, ends);
            let (fixture, _keys, server, serial) = writer.ready();
            let earlier = frames(&fixture) + usize::from(ends == Served);
            server.takes_no_end(writer);
            server.leaves_open(&fixture, ends);
            assert_eq!(server.write(writer, "k1"), Heard::Unknown, "{says:?}");
            server.ends_open(&fixture, ends);
            for name in ["c", "e"] {
                let next = server.send(name, 9);
                assert!(next.is_err(), "{says:?}: {next:?}");
                assert_eq!(frames(&fixture), earlier, "{says:?}");
                assert_eq!(server.ends(writer), ["received"], "{says:?}");
            }
            server.ledger("DROP TRIGGER stops_b");
            if writer == Records {
                let heard = server.write(writer, "k1");
                match ends {
                    Served => assert_eq!(heard, Heard::In(Some(serial + 1))),
                    Unwritten => assert!(matches!(heard, Heard::Out(_)), "{heard:?}"),
                }
            }
            server.updates("d");
            assert_eq!(server.ends(writer), [ends.state()], "{says:?}");
            assert_eq!(server.took(writer), ends == Served, "{says:?}");
            assert_eq!(frames(&fixture), earlier + 1, "{says:?}");
        }
    }
}

/// The timer alone ends a write on a zone that nobody writes to.
/// Breaks: the timer asks for no result of a change of records. The open work does not count it. The
/// end of a refused command is dropped.
#[test]
fn the_timer_alone_gives_the_ledger_an_end() {
    for writer in WRITERS {
        for ends in [Served, Unwritten] {
            let says = (writer, ends);
            let (_fixture, _keys, server, _) = writer.ready();
            assert!(!server.is_open(), "{says:?}");
            server.takes_no_end(writer);
            FAIL_NEXT_APPEND.set(ends == Unwritten);
            let heard = server.write(writer, "k1");
            assert!(!matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
            server.minute();
            assert_eq!(server.ends(writer), ["received"], "{says:?}");
            assert!(server.is_open(), "{says:?}");
            server.ledger("DROP TRIGGER stops_b");
            server.minute();
            assert_eq!(server.ends(writer), [ends.state()], "{says:?}");
            assert!(!server.is_open(), "{says:?}");
            assert_eq!(server.took(writer), ends == Served, "{says:?}");
            assert!(!server.shares.is_in_doubt(), "{says:?}");
        }
    }
}

/// An update whose end the ledger does not take is one entry of its zone too.
/// Break: the next update goes on.
#[test]
fn an_update_whose_end_the_ledger_does_not_take_bars_the_next_one() {
    let (fixture, _keys, server, _) = Records.ready();
    let earlier = frames(&fixture);
    server.ledger(&stops("UPDATE OF state", "OLD.id = 'b'"));
    assert!(is_not_known(&server.send("b", 9)));
    assert!(is_not_known(&server.send("c", 9)));
    assert_eq!(frames(&fixture), earlier + 1);
    server.ledger("DROP TRIGGER stops_b");
    server.updates("c");
    assert_eq!(server.state("b"), CommandState::Activated);
}

/// A save of the files of a zone waits for the end of its last write. A save of another file goes on.
/// Break: the gate of a save asks for the open work alone.
#[test]
fn a_save_of_a_zone_waits_for_the_end_of_its_write() {
    let path = "zones/example-test/zone.toml";
    for writer in WRITERS {
        let (_fixture, _keys, server, _) = writer.ready();
        let files = server.run.manager.generations.current().unwrap().unwrap();
        let files = server.run.manager.generations.directory(files);
        let content = std::fs::read_to_string(files.join(path)).unwrap();
        let content = format!("{content}# a note\n");
        server.takes_no_end(writer);
        assert_eq!(server.write(writer, "k1"), Heard::Unknown, "{writer:?}");
        assert!(!server.saves("n1", path, &content), "{writer:?}");
        assert!(
            server.saves("n2", "server.toml", "# a note\n"),
            "{writer:?}"
        );
        assert_eq!(server.ends(writer), ["received"], "{writer:?}");
        server.ledger("DROP TRIGGER stops_b");
        assert!(server.saves("n3", path, &content), "{writer:?}");
        assert_eq!(server.ends(writer), ["activated"], "{writer:?}");
        assert!(server.took(writer), "{writer:?}");
    }
}

/// A save of another zone goes on while a zone owes an end. The new generation names the last frame
/// that is on the disk for sure as the end of the journal of that zone, and no place after it. A
/// restart from it gives the zone and the command their end.
/// Break: the head of the journal counts the frame that was taken back.
#[test]
fn a_save_of_another_zone_names_no_frame_that_is_not_proven() {
    for writer in WRITERS {
        for ends in [Served, Unwritten] {
            let says = (writer, ends);
            let (fixture, keys, server, _) = writer.ready();
            let earlier = frames(&fixture) + usize::from(ends == Served);
            server.takes_no_end(writer);
            FAIL_NEXT_SYNC.set(ends == Unwritten);
            let heard = server.write(writer, "k1");
            assert!(!matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
            let manager = &server.run.manager;
            let before = manager.generations.current().unwrap();
            add_room_zone(manager);
            assert_eq!(server.ends(writer), ["received"], "{says:?}");
            let revision = manager.generations.current().unwrap();
            assert!(revision > before, "{says:?}");

            let made = manager.recorded_generation(revision.unwrap()).unwrap();
            let marks = made.unwrap().journals;
            let marks = marks.iter().find(|marks| marks.zone == id().as_str());
            let head = marks.unwrap().head;
            let path = fixture.root().join("zones/example-test/updates.jnl");
            let journal = zone::journal::outline(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(journal.frames.len(), earlier, "{says:?}");
            let last = journal.frames.last().unwrap();
            assert_eq!(
                (head.sequence, head.checksum),
                (last.sequence, last.checksum),
                "{says:?}"
            );
            drop(server);

            let server = Updated::of(&fixture, &keys);
            let _renewed = server.run.renew(T0);
            assert_eq!(server.took(writer), ends == Served, "{says:?}");
            assert_eq!(server.ends(writer), [ends.state()], "{says:?}");
            server.updates("d");
        }
    }
}

/// While the frame or the publication of a write of the server is open, an update behind it gets no
/// answer. After that it gets one.
/// Break: a write of the server has no share in the doubt of its zone.
#[test]
fn an_update_behind_an_open_write_of_the_server_gets_no_answer() {
    for writer in WRITERS {
        for ends in [Served, Unwritten] {
            let says = (writer, ends);
            let (fixture, _keys, server, _) = writer.ready();
            server.leaves_open(&fixture, ends);
            assert_eq!(server.write(writer, "k1"), Heard::Unknown, "{says:?}");
            assert!(server.shares.is_in_doubt(), "{says:?}");
            if ends == Unwritten {
                RETRACT_FAILS_AT.set(Some(0));
            }
            let next = server.send("c", 9);
            assert!(is_not_known(&next), "{says:?}: {next:?}");
            server.ends_open(&fixture, ends);
            server.updates("d");
            assert!(!server.shares.is_in_doubt(), "{says:?}");
        }
    }
}

/// A change of records stops after its row. A write that waited for the lock comes first, before the
/// server holds anything for the stop. It ends the row and takes the sequence of the frame.
/// Break: the open work stands after the row.
#[test]
fn a_write_that_waits_behind_a_stop_after_the_row_ends_the_row() {
    let (fixture, keys, server, _) = Records.ready();
    let earlier = frames(&fixture);
    let sent = submission_of(id().as_str(), "k1", None, "op", adds(1));
    STOP_AFTER.set(Some(Step::Begun));
    let manager = &server.run.manager;
    let stopped = catch_unwind(AssertUnwindSafe(|| {
        change_that_unwinds(manager, &sent, ASKS)
    }));
    assert!(stopped.is_err());
    assert_eq!(server.ends(Records), ["received"]);
    server.updates("c");
    assert_eq!(server.ends(Records), ["failed"]);
    assert_eq!(frames(&fixture), earlier + 1);
    assert!(matches!(server.write(Records, "k1"), Heard::Out(_)));
    drop(server);

    let server = Updated::of(&fixture, &keys);
    assert_eq!(server.ends(Records), ["failed"]);
    assert!(server.has("c") && !server.took(Records));
    server.updates("d");
}

/// The clock moves after the version is made. The refusal writes no row, so the same key applies once
/// the clock is right again. The row of a challenge stands before.
/// Break: the row comes before the last look at the clock.
#[test]
fn a_late_refusal_of_the_clock_writes_no_row() {
    for writer in WRITERS {
        let (fixture, keys, server, serial) = writer.ready();
        drop(server);
        let shift = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&shift);
        let clock = clock_that(Clock::Synchronized, T0, move |wall| {
            wall + read.load(Ordering::SeqCst)
        });
        let server = Updated::start(&fixture, &keys, clock, |_| {});
        let earlier = frames(&fixture);
        let step = Arc::clone(&shift);
        at(Step::Version, move || step.store(400, Ordering::SeqCst));
        let heard = server.write(writer, "k1");
        assert!(matches!(heard, Heard::Later(_)), "{writer:?}: {heard:?}");
        let rows: &[&str] = if writer == Acme { &["failed"] } else { &[] };
        assert_eq!(server.ends(writer), rows, "{writer:?}");
        assert_eq!(frames(&fixture), earlier, "{writer:?}");
        assert_eq!(fixture.files(), (true, false), "{writer:?}");
        assert!(!server.shares.is_in_doubt(), "{writer:?}");
        assert_eq!(server.is_unsettled(), None, "{writer:?}");
        shift.store(0, Ordering::SeqCst);
        let heard = server.write(writer, "k1");
        assert!(matches!(heard, Heard::In(_)), "{writer:?}: {heard:?}");
        assert_eq!(server.run.serves(), Ok(serial + 1), "{writer:?}");
    }
}

/// A key names the open write of one zone, and a client sends it again for another zone. The first
/// zone goes on without a restart.
/// Break: the repeat holds the zone of the row, although the open work of this process ends it.
#[test]
fn a_key_sent_for_another_zone_holds_no_zone_of_open_work() {
    for ends in [Served, Unwritten] {
        let (fixture, _keys, server, _) = Records.ready();
        add_room_zone(&server.run.manager);
        server.leaves_open(&fixture, ends);
        assert_eq!(server.write(Records, "k1"), Heard::Unknown, "{ends:?}");
        let other = server.answer("other-test", "k1", None, adds(1));
        assert!(!matches!(&other, RecordChangeAnswer::Stored(stored) if stored.status == 200));
        server.ends_open(&fixture, ends);
        let heard = server.change("k2", adds(2));
        assert!(matches!(heard, Heard::In(_)), "{ends:?}: {heard:?}");
        assert_eq!(
            server.ends(Records),
            [ends.state(), "activated"],
            "{ends:?}"
        );
        server.updates("d");
    }
}

/// The lock of a change serves the write before it first. So `If-Match` and the version of an answer
/// that changes nothing go by the records after that write.
/// Break: they go by the view that the turn before published.
#[test]
fn a_change_goes_by_the_records_that_its_own_turn_serves() {
    let (fixture, _keys, server, serial) = Records.ready();
    assert_eq!(server.change("first", adds(1)), Heard::In(Some(serial + 1)));
    for case in ["stale", "same"] {
        let earlier = frames(&fixture);
        let old = server.tag();
        let name = if case == "stale" { "b" } else { "c" };
        server.leaves_open(&fixture, Served);
        assert!(is_not_known(&server.send(name, 9)), "{case}");
        server.ends_open(&fixture, Served);
        match case {
            "stale" => {
                let heard = server.change_if("k1", Some(&old), adds(2));
                let is_stale = matches!(&heard, Heard::Out(why) if why.contains("version-moved"));
                assert!(is_stale, "{heard:?}");
            }
            _ => {
                let answer = server.answer(id().as_str(), "k2", None, adds(1));
                let RecordChangeAnswer::Stored(stored) = answer else {
                    panic!("{answer:?}");
                };
                assert_eq!(stored.status, 200);
                let body = String::from_utf8(stored.body.to_vec()).unwrap();
                assert!(body.contains(server.tag().trim_matches('"')), "{body}");
            }
        }
        assert_ne!(server.tag(), old, "{case}");
        assert!(server.has(name), "{case}");
        assert_eq!(frames(&fixture), earlier + 1, "{case}");
    }
}

/// The clock goes back after the sweep read its limit, and a person resumes it before the frame. A
/// record whose time is not there yet stays, and nothing is written.
/// Breaks: the last look at the clock does not ask for the limit. It asks the wall clock alone, which
/// can be behind the zone clock.
#[test]
fn a_clock_that_goes_back_after_the_limit_removes_no_record() {
    for resumes in [true, false] {
        let (fixture, keys, server, serial) = Expiry.ready();
        drop(server);
        let behind = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&behind);
        let clock = clock_that(Clock::Synchronized, T0, move |wall| {
            wall - read.load(Ordering::SeqCst)
        });
        let server = Updated::start(&fixture, &keys, clock, |_| {});
        let (earlier, octets) = (frames(&fixture), fixture.octets());
        let clock = Arc::clone(server.run.manager.signing_clock.get().unwrap());
        let step = Arc::clone(&behind);
        at(Step::Version, move || {
            step.store(200, Ordering::SeqCst);
            if resumes {
                clock.resume().unwrap();
            }
        });
        let heard = server.expire();
        if !resumes {
            assert_eq!(heard, Heard::In(Some(serial + 1)));
            continue;
        }
        assert!(matches!(heard, Heard::Later(_)), "{heard:?}");
        assert!(server.has("h0") && server.has("h1"));
        assert_eq!(server.ends(Expiry), [""; 0]);
        assert_eq!(frames(&fixture), earlier);
        assert!(fixture.octets() == octets);
        assert_eq!(server.run.serves(), Ok(serial));
        // Once its time is there, the record goes.
        behind.store(0, Ordering::SeqCst);
        server
            .run
            .manager
            .signing_clock
            .get()
            .unwrap()
            .resume()
            .unwrap();
        assert_eq!(server.expire(), Heard::In(Some(serial + 1)));
    }
}

/// The removal of a challenge is refused, and the ledger does not take that end. The timer gives the
/// same end again: a removal that is refused for good lets its add go, and one that a later try can
/// make keeps it.
/// Break: the late end of each refusal is the one that keeps the add.
#[test]
fn a_late_end_of_a_removal_lets_its_add_go_where_it_is_final() {
    for is_final in [true, false] {
        let (_fixture, _keys, server, _) = Acme.ready();
        assert_eq!(server.write(Acme, "k1"), Heard::In(None));
        let manager = &server.run.manager;
        let held = || manager.control.held_adds().unwrap();
        let add = held().remove(0);
        let txt = add.record.unwrap();
        let owner = dns_proto::Name::from_text(&txt.owner).unwrap();
        let removal = AcmeRecord::remove(id(), owner, &txt.value, add.id).unwrap();
        server.takes_no_end(Acme);
        match is_final {
            true => manager.checkpoints.lock().unwrap().caps.file = 1,
            false => FAIL_NEXT_APPEND.set(true),
        }
        let command = tadoru_core::acme::acme_id();
        let at = UnixSeconds::new(ASKS + 1);
        let heard = manager.zones().submit_acme_record(removal, command, at);
        assert!(matches!(heard, AcmeOutcome::Unsettled(_)), "{heard:?}");
        assert_eq!(server.ends(Acme), ["activated", "received"], "{is_final}");
        assert_eq!(held().len(), 1, "{is_final}");
        server.ledger("DROP TRIGGER stops_b");
        server.minute();
        assert_eq!(server.ends(Acme), ["activated", "failed"], "{is_final}");
        assert_eq!(held().is_empty(), is_final);
        assert!(!server.is_open(), "{is_final}");
    }
}

/// An update that changes nothing has no frame, and its end is one that the zone owes too.
/// Break: the ledger is asked for that end once.
#[test]
fn an_update_that_changes_nothing_owes_its_end() {
    let (fixture, _keys, server, serial) = Expiry.ready();
    server.updates("b");
    let earlier = frames(&fixture);
    server.ledger(&stops("UPDATE OF state", "OLD.id = 'same'"));
    let same = server.send_update("same", add("b", 9), &|| Some(server.shares.one()));
    assert!(same.is_err(), "{same:?}");
    let next = server.send("c", 9);
    assert!(next.is_err(), "{next:?}");
    assert_eq!(frames(&fixture), earlier);
    assert_eq!(server.state("same"), CommandState::Received);
    assert!(server.is_open());
    server.ledger("DROP TRIGGER stops_b");
    server.minute();
    assert_eq!(server.state("same"), CommandState::Activated);
    assert!(!server.is_open());
    assert_eq!(frames(&fixture), earlier);
    // An expiry passes over a zone with a command that waits.
    assert_eq!(server.expire(), Heard::In(Some(serial + 2)));
}

/// A write of the file of the clock fails after the sweep read its limit. The clock is held then, and
/// it still allows a signature. The records stay until the hold ends.
/// Break: the last look at the clock asks for the signature alone.
#[test]
fn a_hold_that_comes_after_the_limit_removes_no_record() {
    let (fixture, _keys, server, serial) = Expiry.ready();
    let (earlier, octets) = (frames(&fixture), fixture.octets());
    let clock = Arc::clone(server.run.manager.signing_clock.get().unwrap());
    let (held, dir) = (Arc::clone(&clock), server._clock.path().to_owned());
    at(Step::Version, move || {
        zone_store::zone_clock::fail_next_write_for_tests(&dir);
        held.resume().unwrap_err();
    });
    let heard = server.expire();
    assert!(matches!(heard, Heard::Later(_)), "{heard:?}");
    assert!(server.has("h0") && server.has("h1"));
    assert_eq!(server.ends(Expiry), [""; 0]);
    assert_eq!(frames(&fixture), earlier);
    assert!(fixture.octets() == octets);
    // The signatures go on in the hold.
    server.updates("c");
    clock.resume().unwrap();
    assert_eq!(server.expire(), Heard::In(Some(serial + 2)));
}

/// A change of records stops right before its row, and the ledger does not read at the next write.
/// There is no row to end, so the zone goes on and the key is free.
/// Break: the end of the open work asks the ledger for the row.
#[test]
fn a_stop_before_the_row_leaves_the_ledger_nothing_to_end() {
    let (fixture, _keys, server, _) = Records.ready();
    let earlier = frames(&fixture);
    let sent = submission_of(id().as_str(), "k1", None, "op", adds(1));
    STOP_AFTER.set(Some(Step::Open));
    let manager = &server.run.manager;
    let stopped = catch_unwind(AssertUnwindSafe(|| {
        change_that_unwinds(manager, &sent, ASKS)
    }));
    assert!(stopped.is_err());
    // It stands before the table of the ledger, and has none of its columns.
    server.ledger("CREATE TEMP TABLE record_changes (other)");
    server.updates("c");
    server.ledger("DROP TABLE temp.record_changes");
    assert_eq!(server.ends(Records), [""; 0]);
    assert_eq!(frames(&fixture), earlier + 1);
    assert_eq!(server.is_unsettled(), None);
    assert!(matches!(server.write(Records, "k1"), Heard::In(_)));
    assert_eq!(server.ends(Records), ["activated"]);
}

/// An add of a challenge failed and is still held, so its record can be in the journal. A removal of
/// it is refused for good, and the add stays held, where the ledger takes that end at once and where the
/// timer gives it.
/// Break: a removal that is refused for good lets each add of its digest go.
#[test]
fn a_removal_refused_for_good_keeps_a_failed_add_held() {
    for is_late in [false, true] {
        let (_fixture, _keys, server, _) = Acme.ready();
        assert_eq!(server.write(Acme, "k1"), Heard::In(None));
        let manager = &server.run.manager;
        let add = manager.control.held_adds().unwrap().remove(0);
        server.ledger("UPDATE commands SET state = 'failed' WHERE id LIKE 'acme:%'");
        let is_held = || manager.control.acme_entry(&add.id).unwrap().unwrap().1;
        let txt = add.record.as_ref().unwrap();
        let owner = dns_proto::Name::from_text(&txt.owner).unwrap();
        let removal = AcmeRecord::remove(id(), owner, &txt.value, add.id.clone()).unwrap();
        if is_late {
            server.takes_no_end(Acme);
        }
        let command = tadoru_core::acme::acme_id();
        let at = UnixSeconds::new(ASKS + 1);
        let heard = manager.zones().submit_acme_record(removal, command, at);
        match is_late {
            true => assert!(matches!(heard, AcmeOutcome::Unsettled(_)), "{heard:?}"),
            false => assert!(matches!(heard, AcmeOutcome::RefusedFinal(_)), "{heard:?}"),
        }
        assert!(is_held(), "{is_late}");
        if is_late {
            assert_eq!(server.ends(Acme), ["failed", "received"]);
            server.ledger("DROP TRIGGER stops_b");
            server.minute();
        }
        assert_eq!(server.ends(Acme), ["failed", "failed"], "{is_late}");
        assert!(is_held(), "{is_late}");
        assert!(!server.is_open(), "{is_late}");
    }
}

/// Another command has the place of a frame in the ledger. The command of the frame is failed then, so
/// nobody hears that it is applied, and the zone owes nothing: the next update goes on. A later turn
/// that ends the write does the same.
/// Breaks: the first caller hears that the write is applied. The turn that ends the write waits once
/// more.
#[test]
fn a_place_that_another_command_holds_is_no_success() {
    for writer in [None, Some(Acme), Some(Expiry)] {
        for is_late in [false, true] {
            let says = (writer, is_late);
            let (fixture, _keys, server, serial) = writer.unwrap_or(Records).ready();
            server.updates("holder");
            let earlier = frames(&fixture);
            server.ledger(
                "INSERT INTO journal_places (command, journal, sequence)
                 SELECT command, journal, sequence + 1 FROM journal_places WHERE command = 'holder'",
            );
            if is_late {
                server.leaves_open(&fixture, Served);
            }
            let ends = || match writer {
                Some(writer) => server.ends(writer),
                None => vec![String::from(server.state("b").label())],
            };
            match writer {
                None => {
                    let heard = server.send("b", 9);
                    assert!(is_not_known(&heard), "{says:?}: {heard:?}");
                }
                Some(writer) => {
                    let heard = server.write(writer, "k1");
                    let is_right = match (writer, is_late) {
                        (Expiry, false) => {
                            matches!(&heard, Heard::Later(why) if why.contains("holder"))
                        }
                        _ => heard == Heard::Unknown,
                    };
                    assert!(is_right, "{says:?}: {heard:?}");
                }
            }
            if is_late {
                assert_eq!(ends(), ["received"], "{says:?}");
                server.ends_open(&fixture, Served);
            } else {
                assert_eq!(ends(), ["failed"], "{says:?}");
            }
            assert_eq!(server.is_open(), is_late, "{says:?}");
            assert_eq!(server.shares.is_in_doubt(), is_late, "{says:?}");
            server.updates("d");
            assert_eq!(ends(), ["failed"], "{says:?}");
            assert_eq!(frames(&fixture), earlier + 2, "{says:?}");
            assert_eq!(server.run.serves(), Ok(serial + 3), "{says:?}");
        }
    }
}
