//! The three writers of a signed zone beside an update: a change of records through the API, the
//! record of an ACME challenge, and an expiry of records.

use std::sync::OnceLock;

use tadoru_core::acme::AcmeOutcome;

use super::checkpoints::{is_made, tick};
use super::*;
use crate::command::journal::acme::AcmeRecord;
use crate::command::journal::expiry_sweep::{ExpiryOutcome, SweepRecorded};
use crate::command::journal::record_submit::tests::{
    adds, pending, start_within, submission, submission_of,
};
use crate::command::journal::record_submit::{
    RECORD_LIMITS, RecordChangeAnswer, RecordChangeOutcome,
};

use crate::command::signing::start::tests::Made;
use crate::command::tests::disk_copy::{are_new_disks, made_once};

mod after_proof;
mod ends;
mod runs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    Records,
    Acme,
    Expiry,
}

use Writer::{Acme, Expiry, Records};

const WRITERS: [Writer; 3] = [Records, Acme, Expiry];

/// The time of each request here, before the clock of the zones.
const ASKS: i64 = NOW + 20;

/// What a writer heard.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Heard {
    /// The zone has the write, with the serial where the answer gives one.
    In(Option<u32>),
    /// The zone is without it for good, for this reason.
    Out(String),
    /// Nothing is kept, and a later try can work.
    Later(String),
    Unknown,
}

/// A change that adds `count` records, and gives each an expiry time where `expires` says one.
fn adds_with(count: usize, expires: Option<i64>) -> zone::Lists {
    let mut lists = adds(count);
    let at = expires.map(|at| u64::try_from(at).unwrap());
    let notes = (lists.add.iter()).zip(at.into_iter().cycle());
    lists.notes = notes
        .map(|(sent, at)| zone::Note {
            item: sent.item.item.clone(),
            comment: zone::NoteField::Keep,
            expires_at: zone::NoteField::Set(at),
        })
        .collect();
    lists
}

/// The number that `body` gives as `field`.
fn number(body: &[u8], field: &str) -> Option<u32> {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    value[field].as_u64().map(|value| value as u32)
}

impl Writer {
    /// A server whose zone is ready for this writer, with the serial that it serves.
    fn ready(self) -> (Fixture, Vec<u8>, Updated, u32) {
        let (fixture, keys, serial) = signed_with_expiry();
        let server = Updated::of(&fixture, &keys);
        if self != Expiry {
            return (fixture, keys, server, serial);
        }
        let first = server.change("first", adds(3));
        assert_eq!(first, Heard::In(Some(serial + 1)));
        // A change of notes alone keeps the serial of the records. It is a new version too, because
        // each frame has one.
        let source = server.run.zone().soa().serial;
        let mut notes = adds_with(2, Some(ASKS + 10));
        notes.add.clear();
        let second = server.change("second", notes);
        assert_eq!(second, Heard::In(Some(serial + 2)));
        assert_eq!(server.run.zone().soa().serial, source);
        (fixture, keys, server, serial + 2)
    }

    /// The start of the id of each command of this writer.
    fn ids(self) -> &'static str {
        match self {
            Records => "records:",
            Acme => "acme:",
            Expiry => "expiry:",
        }
    }
}

/// A new disk whose zone has records with an expiry and its first signatures, with its key file and the
/// serial that serves.
fn new_signed_with_expiry() -> (Fixture, Vec<u8>, u32) {
    let fixture = Fixture::made_with_expiry();
    let keys = key_octets(1);
    let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
    (fixture, keys, serial)
}

/// A copy of one disk of [`new_signed_with_expiry`], which a process makes once. All copies share the key.
fn signed_with_expiry() -> (Fixture, Vec<u8>, u32) {
    static MADE: OnceLock<(Made, Vec<u8>, u32)> = OnceLock::new();
    let (made, keys, serial) = made_once(&MADE, || {
        let (fixture, keys, serial) = new_signed_with_expiry();
        (Made::of(fixture), keys, serial)
    });
    (made.copied(), keys.clone(), *serial)
}

/// A copy of the disk that each writer starts from is as a new disk is, and it serves the same serial.
/// Break: the copies are the ones of a disk with no expiry, or of one with no signature.
#[test]
fn a_copy_of_a_signed_disk_is_as_a_new_one() {
    let random: &[&str] = &[
        "commands.generation",
        "journal_first_revision.journal",
        "journal_highest.journal",
        "journal_places.journal",
        "journals.journal",
        "served_signed.brought_at",
        "served_signed.key",
        "served_signed.since",
        "store.lineage",
        "store.made_at",
        "witness.digest",
        "witness.served_at",
    ];
    let (new, copies) = (
        [(); 2].map(|()| new_signed_with_expiry()),
        [(); 2].map(|()| signed_with_expiry()),
    );
    are_new_disks(
        new.each_ref().map(|(fixture, ..)| fixture.dir.path()),
        &copies.each_ref().map(|(fixture, ..)| fixture.dir.path()),
        random,
    );
    assert!(copies[0].1 == copies[1].1, "the copies share the key");
    for (fixture, keys, serial) in &copies {
        assert_eq!(*serial, new[0].2);
        assert_eq!(fixture.zone.digest(), new[0].0.zone.digest());
        assert_eq!(Updated::of(fixture, keys).run.serves(), Ok(*serial));
    }
}

impl Updated {
    fn write(&self, writer: Writer, key: &str) -> Heard {
        match writer {
            Records => self.change(key, adds(1)),
            Acme => self.challenge(),
            Expiry => self.expire(),
        }
    }

    fn change(&self, key: &str, lists: zone::Lists) -> Heard {
        self.change_if(key, None, lists)
    }

    /// The answer to a change of the zone `zone`, which holds where `tag` is the version of its
    /// records.
    fn answer(
        &self,
        zone: &str,
        key: &str,
        tag: Option<&str>,
        lists: zone::Lists,
    ) -> RecordChangeAnswer {
        let sent = submission_of(zone, key, tag, "op", lists);
        let at = || UnixSeconds::new(ASKS);
        let zones = self.run.manager.zones();
        match zones.submit_record_change(&sent, &at, &|| true, &at) {
            RecordChangeOutcome::Answered(answer) => answer,
            other => panic!("{other:?}"),
        }
    }

    fn change_if(&self, key: &str, tag: Option<&str>, lists: zone::Lists) -> Heard {
        match self.answer(id().as_str(), key, tag, lists) {
            RecordChangeAnswer::Stored(stored) if stored.status == 200 => {
                Heard::In(number(&stored.body, "serial"))
            }
            RecordChangeAnswer::Stored(stored) => {
                Heard::Out(String::from_utf8(stored.body.to_vec()).unwrap())
            }
            RecordChangeAnswer::Again {
                rule: Some("unsettled"),
                command: Some(_),
                ..
            } => Heard::Unknown,
            RecordChangeAnswer::Again { detail, .. } => Heard::Later(detail),
            RecordChangeAnswer::Internal { detail, .. } if detail.contains("can have landed") => {
                Heard::Unknown
            }
            other => panic!("{other:?}"),
        }
    }

    fn challenge(&self) -> Heard {
        let value = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
        let record = AcmeRecord::add(&self.run.live.load(), APEX, value).unwrap();
        let command = tadoru_core::acme::acme_id();
        let zones = self.run.manager.zones();
        match zones.submit_acme_record(record, command, UnixSeconds::new(ASKS)) {
            AcmeOutcome::Applied => Heard::In(None),
            AcmeOutcome::RefusedFinal(why) => Heard::Out(why),
            AcmeOutcome::RefusedRetry(why) => Heard::Later(why),
            AcmeOutcome::Unsettled(_) => Heard::Unknown,
            other => panic!("{other:?}"),
        }
    }

    /// The clock of the sweep is the one of the signatures, as in the server.
    fn expire(&self) -> Heard {
        let manager = &self.run.manager;
        let clock = manager.signing_clock.get().unwrap();
        let zones = manager.zones();
        match zones.submit_record_expiry(&id(), clock, UnixSeconds::new(ASKS + 20)) {
            ExpiryOutcome::Removed { to, .. } => Heard::In(Some(to.value())),
            ExpiryOutcome::Refused { reason, .. } => Heard::Out(reason),
            ExpiryOutcome::Failed {
                recorded: SweepRecorded::Received,
                ..
            } => Heard::Unknown,
            ExpiryOutcome::Failed { reason, .. } | ExpiryOutcome::Deferred { reason } => {
                Heard::Later(reason)
            }
            other @ (ExpiryOutcome::Passed(_) | ExpiryOutcome::Blocked(_)) => {
                Heard::Later(format!("{other:?}"))
            }
            other => panic!("{other:?}"),
        }
    }

    /// Whether the zone that serves has the write of `writer`.
    fn took(&self, writer: Writer) -> bool {
        match writer {
            Records => self.has("h0"),
            Acme => self.has("_acme-challenge"),
            Expiry => !self.has("h0") && !self.has("h1") && self.has("h2"),
        }
    }

    /// The state of each command of `writer`, in order.
    fn ends(&self, writer: Writer) -> Vec<String> {
        let ledger = self.run.manager.control.lock_for_tests();
        let sql = "SELECT state FROM commands WHERE id LIKE ?1 || '%' ORDER BY rowid";
        let mut read = ledger.prepare(sql).unwrap();
        let rows = read.query_map([writer.ids()], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// A ledger that takes no end of a command of `writer`.
    fn takes_no_end(&self, writer: Writer) {
        let when = format!("OLD.id LIKE '{}%'", writer.ids());
        self.ledger(&stops("UPDATE OF state", &when));
    }

    fn updates(&self, name: &str) {
        let done = self.send(name, 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{name}: {done:?}");
    }
}

/// Each writer has its answer once the zone serves the write with its signatures. The answer gives
/// the serial that the clients get, and a repeat gives the same one after a restart.
/// Breaks: the version is not published. The answer gives the serial of the records. A change of
/// notes alone finds that the zone has its version.
#[test]
fn each_writer_serves_signed_when_its_answer_comes() {
    for writer in WRITERS {
        let (fixture, keys, server, serial) = writer.ready();
        let earlier = frames(&fixture);
        let heard = server.write(writer, "k1");
        let says = match writer {
            Acme => None,
            _ => Some(serial + 1),
        };
        assert_eq!(heard, Heard::In(says), "{writer:?}");
        assert!(server.took(writer), "{writer:?}");
        assert_eq!(server.run.serves(), Ok(serial + 1), "{writer:?}");
        assert_eq!(fixture.serial(), serial + 1, "{writer:?}");
        assert_eq!(fixture.files(), (true, false), "{writer:?}");
        assert_eq!(frames(&fixture), earlier + 1, "{writer:?}");
        assert_eq!(server.ends(writer), ["activated"], "{writer:?}");
        assert_eq!(server.is_unsettled(), None, "{writer:?}");
        let renewed = server.run.renew(T0);
        assert!(matches!(renewed, Renewed::Same), "{writer:?}: {renewed:?}");
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.run.serves(), Ok(serial + 1), "{writer:?}");
        assert!(server.took(writer), "{writer:?}");
        if writer == Records {
            assert_eq!(server.write(writer, "k1"), heard);
            // The same record under another key changes nothing.
            assert_eq!(server.write(writer, "k2"), heard);
            assert_eq!(server.run.serves(), Ok(serial + 1));
        }
        server.updates("c");
        assert_eq!(server.run.serves(), Ok(serial + 2), "{writer:?}");
    }
}

/// A stop at each step of each writer. The next write or the next start ends what the stop left, and
/// the journal has one frame of it at most.
/// Breaks: the work stands after the frame. A stop before the row stops the zone. The change of records holds its zone although the next
/// write ends it.
#[test]
fn a_stop_at_each_step_of_each_writer_is_settled() {
    let steps = [
        Step::Version,
        Step::Open,
        Step::Begun,
        Step::Append,
        Step::Frame,
        Step::Row,
        Step::Served,
    ];
    for writer in WRITERS {
        for step in steps {
            for goes_on in [true, false] {
                let says = (writer, step, goes_on);
                let (fixture, keys, server, _) = writer.ready();
                let earlier = frames(&fixture);
                STOP_AFTER.set(Some(step));
                let _ = catch_unwind(AssertUnwindSafe(|| server.write(writer, "k1")));
                assert_eq!(STOP_AFTER.get(), None, "{says:?}");
                let has_frame = match step {
                    Step::Version | Step::Open | Step::Begun => false,
                    // The next write takes a frame back that the server took no note of.
                    Step::Append => !goes_on,
                    Step::Frame | Step::Row | Step::Served => true,
                };
                if goes_on {
                    let next = server.send("c", 9);
                    assert!(next.is_ok(), "{says:?}: {next:?}");
                    assert_eq!(server.took(writer), has_frame, "{says:?}");
                    let new = usize::from(has_frame) + 1;
                    assert_eq!(frames(&fixture), earlier + new, "{says:?}");
                }
                drop(server);

                let server = Updated::of(&fixture, &keys);
                let renewed = server.run.renew(T0);
                let is_whole = matches!(renewed, Renewed::Same | Renewed::Moved { .. });
                assert!(is_whole, "{says:?}: {renewed:?}");
                assert_eq!(server.took(writer), has_frame, "{says:?}");
                let ends: &[&str] = match (has_frame, step, writer) {
                    (true, ..) => &["activated"],
                    // The row comes after the version.
                    (false, Step::Version | Step::Open, _) => &[],
                    (false, ..) => &["failed"],
                };
                assert_eq!(server.ends(writer), ends, "{says:?}");
                server.updates("d");
            }
        }
    }
}

/// An append that failed is taken back at once, or by a later turn. The answer says so once the frame
/// is gone for sure, and a new try serves.
/// Breaks: the end of a change of records is the one of a command. Its row settles before the proof.
/// The record of a challenge stays held.
#[test]
fn a_failed_append_of_each_writer_is_taken_back() {
    for writer in WRITERS {
        for is_late in [false, true] {
            let says = (writer, is_late);
            let (fixture, _keys, server, serial) = writer.ready();
            let earlier = frames(&fixture);
            FAIL_NEXT_SYNC.set(true);
            RETRACT_FAILS_AT.set(is_late.then_some(0));
            let heard = server.write(writer, "k1");
            match (is_late, writer) {
                (true, _) => {
                    assert_eq!(heard, Heard::Unknown, "{says:?}");
                    assert_eq!(server.ends(writer), ["received"], "{says:?}");
                    assert!(server.is_unsettled().is_some(), "{says:?}");
                    let later = UnixSeconds::new(NOW + 81);
                    (server.run.manager.zones().signing()).settle_open(later);
                }
                (false, Records) => {
                    assert!(matches!(&heard, Heard::Out(why) if why.contains("append-refused")));
                }
                (false, _) => assert!(matches!(heard, Heard::Later(_)), "{says:?}: {heard:?}"),
            }
            assert_eq!(server.ends(writer), ["failed"], "{says:?}");
            assert_eq!(server.is_unsettled(), None, "{says:?}");
            assert_eq!(frames(&fixture), earlier, "{says:?}");
            assert_eq!(server.run.serves(), Ok(serial), "{says:?}");
            if writer == Records {
                // The key keeps its answer.
                let again = server.write(writer, "k1");
                assert!(matches!(again, Heard::Out(_)), "{says:?}: {again:?}");
            }
            if writer == Acme {
                let ledger = server.run.manager.control.lock_for_tests();
                let sql = "SELECT count(*) FROM acme_records WHERE held = 1";
                let held: i64 = ledger.query_row(sql, [], |row| row.get(0)).unwrap();
                assert_eq!(held, 0, "{says:?}");
            }
            let heard = server.write(writer, "k2");
            assert!(matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
            assert!(server.took(writer), "{says:?}");
            assert_eq!(frames(&fixture), earlier + 1, "{says:?}");
        }
    }
}

/// A ledger that does not take the end of a write leaves the answer open. No other write of the zone
/// goes on before the ledger has it, where the end is one of a change of records.
/// Breaks: the result bars nothing. The try of a result stops at each zone with a signing policy.
#[test]
fn a_ledger_that_takes_no_end_of_a_writer_is_asked_again() {
    for writer in WRITERS {
        for is_served in [true, false] {
            let says = (writer, is_served);
            if !is_served && writer != Records {
                // Its row waits for the next start, as the one of an update.
                continue;
            }
            let (fixture, _keys, server, serial) = writer.ready();
            let earlier = frames(&fixture);
            server.takes_no_end(writer);
            FAIL_NEXT_APPEND.set(!is_served);
            assert_eq!(server.write(writer, "k1"), Heard::Unknown, "{says:?}");
            assert_eq!(server.took(writer), is_served, "{says:?}");
            if writer == Records {
                assert!(server.send("c", 9).is_err(), "{says:?}");
                let new = usize::from(is_served);
                assert_eq!(frames(&fixture), earlier + new, "{says:?}");
            }
            server.ledger("DROP TRIGGER stops_b");
            if writer == Records {
                let heard = server.write(writer, "k1");
                match is_served {
                    true => assert_eq!(heard, Heard::In(Some(serial + 1))),
                    false => assert!(matches!(heard, Heard::Out(_)), "{heard:?}"),
                }
            }
            server.updates("d");
            let end = if is_served { "activated" } else { "failed" };
            assert_eq!(server.ends(writer), [end], "{says:?}");
        }
    }
}

/// A refusal before the frame writes no frame and no file, and no row of a change of records or of
/// an expiry. So the same key lands once the reason is gone.
/// Breaks: the row comes before the version. A set of zones that is full refuses the record of a
/// challenge for good. The store is not asked before the first write.
#[test]
fn a_refusal_of_each_writer_writes_nothing() {
    for writer in WRITERS {
        for case in ["clock", "key", "room", "store"] {
            let says = (writer, case);
            let (fixture, keys, server, serial) = writer.ready();
            drop(server);
            let (earlier, octets) = (frames(&fixture), fixture.octets());
            let server = match case {
                "clock" => Updated::by(&fixture, &keys, T0, Clock::Wrong),
                "key" => Updated::of(&fixture, &key_octets(2)),
                _ => Updated::of(&fixture, &keys),
            };
            match case {
                "room" => {
                    let served = server.run.zone().served_count();
                    let reserve = server.run.live.record_reserve();
                    reserve.set(zone::MAX_SET_RECORDS - served);
                }
                "store" => state(&fixture, "UPDATE witness SET serial = serial + 5"),
                _ => {}
            }
            let heard = server.write(writer, "k1");
            // An expiry makes the zone smaller, so it needs no room.
            if (writer, case) == (Expiry, "room") {
                assert_eq!(heard, Heard::In(Some(serial + 1)));
                continue;
            }
            assert!(matches!(heard, Heard::Later(_)), "{says:?}: {heard:?}");
            let ends: &[&str] = if writer == Acme { &["failed"] } else { &[] };
            assert_eq!(server.ends(writer), ends, "{says:?}");
            assert_eq!(frames(&fixture), earlier, "{says:?}");
            assert_eq!(server.run.serves(), Ok(serial), "{says:?}");
            assert!(fixture.octets() == octets, "{says:?}");
            assert_eq!(fixture.files(), (true, false), "{says:?}");
            drop(server);

            if case == "store" {
                state(&fixture, "UPDATE witness SET serial = serial - 5");
            }
            let server = Updated::of(&fixture, &keys);
            let heard = server.write(writer, "k1");
            assert!(matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
        }
    }
}

/// While the write before it has no known end, no writer appends a frame. Once it has, each goes on.
/// Break: a writer goes past the barrier.
#[test]
fn each_writer_waits_for_the_write_before_it() {
    for writer in WRITERS {
        let (fixture, _keys, server, serial) = writer.ready();
        let earlier = frames(&fixture);
        assert!(is_not_known(&send_with_no_row(&server, &fixture)));
        let heard = server.write(writer, "k1");
        let right = match writer {
            Records => heard == Heard::Unknown,
            _ => matches!(heard, Heard::Later(_)),
        };
        assert!(right, "{writer:?}: {heard:?}");
        assert_eq!(server.ends(writer), [""; 0], "{writer:?}");
        assert_eq!(frames(&fixture), earlier + 1, "{writer:?}");
        state(&fixture, "DROP TRIGGER no_row");
        let heard = server.write(writer, "k1");
        assert!(matches!(heard, Heard::In(_)), "{writer:?}: {heard:?}");
        assert!(server.has("b") && server.took(writer), "{writer:?}");
        assert_eq!(server.run.serves(), Ok(serial + 2), "{writer:?}");
    }
}

/// 300 records that expire at one time leave the zone in one version and one frame.
/// Break: one write for each record.
#[test]
fn many_records_expire_in_one_version() {
    let (fixture, _keys, server, serial) = Records.ready();
    assert_eq!(
        server.change("adds", adds(300)),
        Heard::In(Some(serial + 1))
    );
    let mut notes = adds_with(300, Some(ASKS + 10));
    notes.add.clear();
    assert_eq!(server.change("notes", notes), Heard::In(Some(serial + 2)));
    let (earlier, records) = (frames(&fixture), server.run.zone().holds().count());
    assert_eq!(server.expire(), Heard::In(Some(serial + 3)));
    assert_eq!(server.run.zone().holds().count(), records - 300);
    assert_eq!(frames(&fixture), earlier + 1);
    assert_eq!(server.run.serves(), Ok(serial + 3));
}

/// A record that no signature covers is refused for good, and the key keeps that. Nothing is written.
/// Break: the refusal is one for now.
#[test]
fn a_record_that_takes_no_signature_is_refused_for_good() {
    let (fixture, _keys, server, serial) = Records.ready();
    let earlier = frames(&fixture);
    let mut lists = adds(1);
    lists.add[0].item.lifetime = dns_proto::Ttl::new(345_601);
    let heard = server.change("k1", lists.clone());
    assert!(
        matches!(&heard, Heard::Out(why) if why.contains("\"broken\"") && why.contains("345601")),
        "{heard:?}"
    );
    assert!(matches!(server.change("k1", lists), Heard::Out(_)));
    assert_eq!(frames(&fixture), earlier);
    assert_eq!(server.run.serves(), Ok(serial));
}

/// The changes through the API of a signed zone come to their bound. One tick of the timer folds
/// them, and the next change starts.
/// Break: the timer drops a signed zone.
#[test]
fn a_checkpoint_gives_the_changes_of_a_signed_zone_their_room_back() {
    let (_fixture, _keys, server, _) = Records.ready();
    let manager = &server.run.manager;
    server.is_due_at_one();
    for (key, count) in [("k1", 1), ("k2", 2)] {
        let heard = server.change(key, adds(count));
        assert!(matches!(heard, Heard::In(_)), "{key}: {heard:?}");
    }
    // The change at the end of the journal stays in the way, also in the files.
    let limits = state::RecordLimits {
        zone_pinned: std::num::NonZeroU64::new(2).unwrap(),
        ..RECORD_LIMITS
    };
    let starts = |key: &str| {
        let sent = submission("example-test", key, None, "op");
        start_within(manager, &sent, (NOW + 80, &limits), |_| pending())
    };
    assert_eq!(starts("k3"), state::RecordStarted::PinnedZone);
    assert_eq!(server.due(), (1, 0));
    assert!(is_made(&tick(manager, 1).unwrap()));
    let next = starts("k3");
    assert!(matches!(next, state::RecordStarted::New(_)), "{next:?}");
}
