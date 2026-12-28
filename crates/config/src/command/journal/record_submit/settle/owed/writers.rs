//! Each writer of a journal tries what its zone owes right after it takes the lock of the applier:
//! a result that the ledger takes then lets the writer go on, one
//! that the ledger does not take refuses the writer as the barrier did, and one that the ledger
//! disagrees with stops the zone, and the writer answers as for a stopped zone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use super::{LEDGER_CALLS, LEDGER_FAILS, TRIED_UNDER_LOCK};
use crate::ConfigManager;
use crate::command::journal::updates::tests::{add, command as update, waits_while};
use settings::live::Live;

/// The writers of a journal, as [`write`] runs them.
const WRITERS: [&str; 7] = [
    "update",
    "acme",
    "record change",
    "checkpoint",
    "freeze",
    "thaw",
    "prune",
];

/// A value of a challenge.
const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// The wall clock of the checkpoints in these tests, at which the try of a writer settles.
const WALL: i64 = 4242;

/// The clock of a change of records in these tests, at which its try settles.
const REQUEST: i64 = 777;

/// The clock of the serial of a change of records in these tests, which its try never reads.
const SERIAL: i64 = 555;

fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// A server that orders a certificate with dns-01, whose zone `example-test` owes the settlement
/// `failed` of a change of records whose append the journal refused, as a landing leaves it, under
/// the revision that runs. Where `stops`, another writer settled the row another way, so the try
/// of the next writer stops the zone.
struct Owing {
    _dir: tempfile::TempDir,
    manager: ConfigManager,
    live: Arc<Live>,
    key: state::RecordKey,
}

fn owing(stops: bool) -> Owing {
    let (dir, manager, live) = crate::command::journal::updates::tests::serving();
    manager.set_wall_clock_for_tests(|| WALL);
    let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n";
    manager
        .submit(
            crate::command::tests::command(
                "acme-node",
                crate::Payload::ReplaceFile {
                    path: std::path::PathBuf::from(settings::node::FILE),
                    content: node.into(),
                },
            ),
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .zones()
        .submit_update(update("u0", add("z", 9)), UnixSeconds::new(101))
        .unwrap();
    let key = manager.owe_refused_change_for_tests(&example(), "k0");
    if stops {
        let row = manager
            .control
            .stored_record_change(&key, UnixSeconds::new(130))
            .unwrap()
            .unwrap();
        manager
            .control
            .settle_record_change(&key, row.command(), UnixSeconds::new(125), |_| {
                state::RecordSettlement::Failed {
                    status: state::ProblemStatus::new(500).unwrap(),
                    problem: String::from("another writer refused it"),
                    body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
                }
            })
            .unwrap();
    }
    Owing {
        _dir: dir,
        manager,
        live,
        key,
    }
}

impl Owing {
    fn owed(&self) -> bool {
        self.manager
            .owed
            .lock()
            .unwrap()
            .contains_key(&Some(example()))
    }

    /// The time at which the row of the key settled, where it did.
    fn settled_at(&self) -> Option<i64> {
        match self
            .manager
            .control
            .stored_record_change(&self.key, UnixSeconds::new(9_999))
            .unwrap()
            .unwrap()
            .result()
        {
            state::RecordResult::Settled { at, .. } => Some(*at),
            state::RecordResult::Pending { .. } => None,
        }
    }

    fn stopped(&self) -> bool {
        self.manager
            .locked_for_tests(|locked| locked.zone_book().is_stopped(&example()))
    }
}

/// The writer `writer` of the journal of `example-test`, run once: `Ok` where it did its work,
/// and `Err` with its words where it was refused.
fn write(owing: &Owing, writer: &str) -> Result<(), String> {
    let (manager, id) = (&owing.manager, &example());
    let by_hand = crate::command::tests::by_hand;
    let words = |error: &dyn std::fmt::Display| error.to_string();
    match writer {
        "update" => manager
            .zones()
            .submit_update(update("u7", add("w", 3)), UnixSeconds::new(130))
            .map(drop)
            .map_err(|error| words(&error)),
        "acme" => {
            let record = crate::command::journal::acme::AcmeRecord::add(
                &owing.live.load(),
                "example.test",
                VALUE,
            )
            .unwrap();
            match manager.zones().submit_acme_record(
                record,
                tadoru_core::acme::acme_id(),
                UnixSeconds::new(130),
            ) {
                tadoru_core::acme::AcmeOutcome::Applied => Ok(()),
                tadoru_core::acme::AcmeOutcome::RefusedRetry(words)
                | tadoru_core::acme::AcmeOutcome::Unsettled(words) => Err(words),
                other => Err(format!("{other:?}")),
            }
        }
        "record change" => {
            let sent = super::super::super::tests::submission("example-test", "k7", None, "op");
            match manager.zones().submit_record_change(
                &sent,
                &|| UnixSeconds::new(REQUEST),
                &|| true,
                &|| UnixSeconds::new(SERIAL),
            ) {
                super::super::super::RecordChangeOutcome::Answered(
                    super::super::super::RecordChangeAnswer::Stored(stored),
                ) if stored.status == 200 => Ok(()),
                super::super::super::RecordChangeOutcome::Answered(
                    super::super::super::RecordChangeAnswer::Again { detail, .. },
                ) => Err(detail),
                other => Err(format!("{other:?}")),
            }
        }
        "checkpoint" => match manager.zones().checkpoint(
            id,
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(130),
        ) {
            Ok(crate::command::zone_files::checkpoint::Checkpointed::Made(_)) => Ok(()),
            Ok(other) => Err(format!("{other:?}")),
            Err(error) => Err(words(&error)),
        },
        "freeze" => match manager.zones().freeze(
            id,
            tadoru_core::CommandId::new("f7").unwrap(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(130),
        ) {
            Ok(crate::command::zone_files::freeze::Freeze::Made(_)) => Ok(()),
            Ok(other) => Err(format!("{other:?}")),
            Err(error) => Err(words(&error)),
        },
        // The zone is not frozen, so a thaw that goes past its barrier answers so.
        "thaw" => manager
            .zones()
            .thaw(
                id,
                tadoru_core::CommandId::new("t7").unwrap(),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(130),
                crate::command::zone_files::thaw::ThawSerial::AsWritten,
            )
            .map(drop)
            .map_err(|error| words(&error)),
        _ => {
            // The lock file of the prune, which the start of a server makes. The journal of the
            // zone has nothing to drop, so the prune answers nothing either way.
            state::prune_lock::PruneLock::make(&owing._dir.path().join("state")).unwrap();
            manager
                .zones()
                .run_one_due_prune(std::time::Instant::now(), false);
            Ok(())
        }
    }
}

/// Each writer of the journal of a zone that owes a decided result tries it right after its
/// lock, with the lock held: the ledger takes it at the wall clock of the checkpoints, or at the
/// clock of the request for a change of records, the entry goes, and the writer does its work.
#[test]
fn each_writer_settles_what_its_zone_owes_and_goes_on() {
    for writer in WRITERS {
        let owing = owing(false);
        TRIED_UNDER_LOCK.with(|under| under.set(None));
        LEDGER_CALLS.with(|calls| calls.set(0));
        let wrote = write(&owing, writer);
        assert!(wrote.is_ok(), "{writer}: {wrote:?}");
        assert!(!owing.owed(), "{writer}");
        let at = match writer {
            "record change" => REQUEST,
            _ => WALL,
        };
        assert_eq!(owing.settled_at(), Some(at), "{writer}");
        assert_eq!(
            TRIED_UNDER_LOCK.with(std::cell::Cell::get),
            Some(true),
            "{writer}"
        );
        assert!(LEDGER_CALLS.with(std::cell::Cell::get) >= 1, "{writer}");
    }
}

/// A command that its names refuse settles nothing, because its word is asked before the try. One that
/// the files refuse comes after the try: what an earlier change owed settles, as for every writer, and
/// nothing of the refused command is there. Break: try before the names, or record before the files.
#[test]
fn a_refused_command_leaves_nothing_of_its_own_beside_an_owed_result() {
    use tadoru_core::rights::{Authority, Level, Rights, Section, Word};
    let few = Authority::Account {
        rights: Rights::on_section(Section::Zones, Level::Modify).unwrap(),
        word: Word::Role,
        read: std::time::Instant::now(),
    };
    let rename = crate::Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: crate::command::tests::ZONE_META.replace("example.test", "other.test"),
    };
    let server = crate::command::tests::replace("server.toml", "max_retries = 7\n");
    for (payload, settles) in [(server, false), (rename, true)] {
        let owing = owing(false);
        let manager = &owing.manager;
        let next = manager.control.next_revision().unwrap();
        let sent = crate::Command {
            authority: few.clone(),
            ..crate::command::tests::command("refused", payload)
        };
        let refused = manager.submit(sent, UnixSeconds::new(130));
        assert!(
            matches!(refused, Err(crate::CommandError::NotAllowed { .. })),
            "{refused:?}"
        );
        assert_eq!(owing.owed(), !settles);
        let id = crate::command::tests::id("refused");
        assert!(manager.command_of(&id).unwrap().is_none());
        assert_eq!(manager.control.next_revision().unwrap(), next);
    }
}

/// A change of records without the right settles nothing that its zone owes: the zone is asked before
/// the try, and so is the row of the key, where another writer of the ledger started it while the request
/// waited for the lock. Break: ask for one of the two after the try.
#[test]
fn a_refused_change_of_records_settles_nothing() {
    use crate::command::journal::record_submit::tests::{adds, pending, start};
    use crate::command::journal::record_submit::{
        QuotaScope, RecordChangeAnswer, RecordChangeOutcome, RecordSubmission,
    };
    use tadoru_core::rights::{Authority, Level, Rights, Word};
    let word = |zone: &str| Authority::Account {
        rights: Rights::on_zone(dns_proto::Name::from_text(zone).unwrap(), Level::Modify),
        word: Word::Role,
        read: std::time::Instant::now(),
    };
    let sent = |zone: &str, word| {
        RecordSubmission::new(
            zone::ZoneId::new(zone).unwrap(),
            crate::command::journal::record_change::CallerId::new("acct-1").unwrap(),
            &crate::command::journal::record_change::IdempotencyKey::new("late").unwrap(),
            adds(1),
            None,
            (String::from("op"), word, tadoru_core::Acting::server()),
            QuotaScope::Shared,
        )
        .unwrap()
    };
    let refused = |outcome| {
        matches!(
            outcome,
            RecordChangeOutcome::Answered(RecordChangeAnswer::NotAllowed { .. })
        )
    };
    let clock = || UnixSeconds::new(REQUEST);
    let owing = owing(false);
    let zones = owing.manager.zones();
    let none = sent("example-test", word("other.test"));
    assert!(refused(zones.submit_record_change(
        &none,
        &clock,
        &|| true,
        &clock
    )));
    assert!(owing.owed());

    // The row of the key is of a zone that the server does not hold, which no name of a zone covers. It
    // comes with the second read of the clock, which is the first under the lock.
    let first = sent("gone-test", Authority::Socket);
    let own = sent("example-test", word("example.test"));
    let reads = std::cell::Cell::new(0);
    let late = || {
        reads.set(reads.get() + 1);
        if reads.get() == 2 {
            start(&owing.manager, &first, REQUEST, |_| pending());
        }
        clock()
    };
    assert!(refused(zones.submit_record_change(
        &own,
        &late,
        &|| true,
        &clock
    )));
    assert!(reads.get() >= 2 && owing.owed());
    // The twin with the right on every zone settles it.
    let every = sent("example-test", Authority::Socket);
    assert!(!refused(zones.submit_record_change(
        &every,
        &clock,
        &|| true,
        &clock
    )));
    assert!(!owing.owed());
}

/// Each writer of the journal of a zone whose try finds a ledger that still fails is refused as
/// the barrier refuses it, with the result still owed and the row still pending. A second change
/// of records waits the same way, with `503` `unsettled`.
#[test]
fn each_writer_waits_where_the_ledger_still_fails() {
    for writer in WRITERS {
        let owing = owing(false);
        LEDGER_FAILS.with(|fails| fails.set(2));
        let wrote = write(&owing, writer);
        LEDGER_FAILS.with(|fails| fails.set(0));
        if writer != "prune" {
            let words = wrote.expect_err(writer);
            assert!(words.contains("owes the result"), "{writer}: {words}");
        }
        assert!(owing.owed(), "{writer}");
        assert_eq!(owing.settled_at(), None, "{writer}");
    }
}

/// Each writer of the journal of a zone whose try finds the row settled another way stops the
/// zone, and answers as it answers for a stopped zone, with no word of a result owed. The entry
/// goes.
#[test]
fn each_writer_answers_a_zone_that_its_try_stops() {
    for writer in WRITERS {
        let owing = owing(true);
        let wrote = write(&owing, writer);
        if writer != "prune" {
            let words = wrote.expect_err(writer);
            assert!(words.contains("stopped"), "{writer}: {words}");
            assert!(!words.contains("owes the result"), "{writer}: {words}");
        }
        assert!(owing.stopped(), "{writer}");
        assert!(!owing.owed(), "{writer}");
    }
}

/// Each writer of the journal of a zone that this server signs, or that it served signed, is refused
/// before anything runs: no frame, no call of the ledger, and the row and its result stay. The
/// refusal is no stop of the zone. The signing refuses no freeze, no thaw and no checkpoint of a zone with
/// a policy, so there the change that has no end refuses them. A prune says nothing, so the result that stays is its
/// proof.
/// Break: a writer that the signing refuses runs.
#[test]
fn no_writer_runs_for_a_signed_zone() {
    use crate::command::signing::guard::tests::{serve_signed, sign_live};
    for case in ["a policy", "served signed"] {
        for writer in WRITERS {
            let owing = owing(false);
            let what = format!("{case}, {writer}");
            match case {
                "a policy" => sign_live(&owing.live, &example()),
                _ => serve_signed(&owing._dir, "example.test"),
            }
            let file = crate::command::journal::updates::tests::journal(&owing._dir);
            let journal = std::fs::read(&file).unwrap();
            let revision = owing.manager.generations.current().unwrap();
            LEDGER_CALLS.with(|calls| calls.set(0));
            let wrote = write(&owing, writer);
            // Each writer by its name, so one that opens needs a line of its own.
            let says = match (case, writer) {
                (_, "update" | "acme" | "record change") => Some("cannot change a signed zone"),
                ("a policy", "freeze") => Some("has not settled"),
                ("a policy", "thaw" | "checkpoint") => {
                    Some("owes the result of the change of records")
                }
                ("served signed", "freeze" | "thaw" | "checkpoint") => {
                    Some("cannot change a signed zone")
                }
                (_, "prune") => None,
                _ => panic!("{what} has no expectation"),
            };
            match says {
                None => assert_eq!(wrote, Ok(()), "{what}"),
                Some(says) => {
                    let words = wrote.expect_err(&what);
                    assert!(words.contains(says), "{what}: {words}");
                }
            }
            assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{what}");
            assert!(owing.owed(), "{what}");
            assert_eq!(owing.settled_at(), None, "{what}");
            assert!(!owing.stopped(), "{what}");
            assert_eq!(std::fs::read(&file).unwrap(), journal, "{what}");
            assert_eq!(
                owing.manager.generations.current().unwrap(),
                revision,
                "{what}"
            );
        }
    }
}

/// The same where the zone owes nothing, so no refusal comes from an owed result. A freeze writes one
/// frame, and the zone is frozen. A checkpoint makes a revision, and the journal stays. A thaw finds that
/// the zone is not frozen. For each other writer the journal and the revision stay.
/// Breaks: a writer that the signing refuses runs. The freeze or the checkpoint is refused.
#[test]
fn no_writer_runs_for_a_signed_zone_that_owes_nothing() {
    use crate::command::signing::guard::tests::sign_live;
    for writer in WRITERS {
        let owing = owing(false);
        drop(owing.manager.hold_applying_tried().unwrap());
        assert!(!owing.owed(), "{writer}");
        sign_live(&owing.live, &example());
        let file = crate::command::journal::updates::tests::journal(&owing._dir);
        let journal = std::fs::read(&file).unwrap();
        let revision = owing.manager.generations.current().unwrap();
        let wrote = write(&owing, writer);
        // Each writer by its name, so one that opens needs a line of its own.
        let says = match writer {
            // This process has no serial witness, so the zone gets no signed version.
            "update" | "acme" | "record change" => Some("no new signed version"),
            "checkpoint" | "freeze" | "thaw" | "prune" => None,
            _ => panic!("{writer} has no expectation"),
        };
        match says {
            None => assert_eq!(wrote, Ok(()), "{writer}"),
            Some(says) => {
                let words = wrote.expect_err(writer);
                assert!(words.contains(says), "{writer}: {words}");
            }
        }
        let zones = owing.live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == example()).unwrap();
        let is_freeze = writer == "freeze";
        assert_eq!(zone.frozen().is_some(), is_freeze, "{writer}");
        let is_same = std::fs::read(&file).unwrap() == journal;
        assert_eq!(is_same, !is_freeze, "{writer}");
        // A freeze makes a checkpoint first.
        let is_same = owing.manager.generations.current().unwrap() == revision;
        let makes_one = matches!(writer, "freeze" | "checkpoint");
        assert_eq!(is_same, !makes_one, "{writer}");
    }
}

/// The try of every owed result, as a generation runs it, reads no clock for a signed zone.
#[test]
fn the_try_of_a_signed_zone_reads_no_clock() {
    let owing = owing(false);
    crate::command::signing::guard::tests::sign_live(&owing.live, &example());
    owing
        .manager
        .set_wall_clock_for_tests(|| panic!("the try read the clock"));
    LEDGER_CALLS.with(|calls| calls.set(0));
    let tried = owing.manager.hold_applying_tried().unwrap();
    assert!(tried.stopped().is_empty());
    drop(tried);
    assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0);
    assert!(owing.owed());
}

/// The tick takes a zone that was served signed and has no policy off its queue, with no failure noted,
/// and the zone that is due after it takes its checkpoint in the same tick.
#[test]
fn the_tick_passes_over_a_zone_that_was_served_signed() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    crate::command::journal::updates::tests::add_room_zone(&manager);
    for change in [
        update("u0", add("z", 9)),
        crate::command::journal::updates::tests::other_command("o0", 6),
    ] {
        manager
            .zones()
            .submit_update(change, UnixSeconds::new(100))
            .unwrap();
    }
    let other = zone::ZoneId::new("other-test").unwrap();
    due_for_room(&manager, &example());
    due_for_room(&manager, &other);
    crate::command::signing::guard::tests::serve_signed(&dir, "example.test");
    let ticked = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(130),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ticked, Some((zone, Ok(_))) if *zone == other),
        "{ticked:?}"
    );
    let checkpoints = manager.checkpoints.lock().unwrap();
    assert!(!checkpoints.due.contains_key(&example()));
    assert!(!checkpoints.failed.contains_key(&example()));
}

/// A client update tries the owed result before `wanted`: the entry is gone when `wanted` runs.
#[test]
fn a_client_update_tries_before_wanted() {
    let owing = owing(false);
    let asked = std::cell::Cell::new(false);
    let wanted = || {
        asked.set(true);
        assert!(!owing.owed(), "the try came first");
        true
    };
    owing
        .manager
        .zones()
        .submit_update_while(
            update("u7", add("w", 3)),
            UnixSeconds::new(130),
            waits_while(&wanted),
            &|| UnixSeconds::new(130),
        )
        .unwrap();
    assert!(asked.get());
}

/// The checkpoint with the server stopped keeps its refusal: it calls no settlement, and the row
/// stays pending.
#[test]
fn the_checkpoint_with_the_server_stopped_settles_nothing() {
    let owing = owing(false);
    let owed = owing
        .manager
        .owed
        .lock()
        .unwrap()
        .get(&Some(example()))
        .cloned()
        .unwrap();
    let live = Arc::new(Live::starting());
    let stopped = ConfigManager::open(&crate::command::tests::roots_of(&owing._dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    stopped.owed.lock().unwrap().insert(Some(example()), owed);
    LEDGER_CALLS.with(|calls| calls.set(0));
    let refused = stopped
        .stopped()
        .checkpoint_with_server_stopped(
            &example(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(130),
        )
        .expect_err("the zone owes a result");
    assert!(refused.to_string().contains("owes the result"), "{refused}");
    assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0);
    assert_eq!(owing.settled_at(), None);
}

/// A freeze tries again at its second lock: a result that the zone came to owe between its two
/// locks is settled there, in the ledger at the wall clock, and the freeze goes on; a row that a
/// start left refuses it.
#[test]
fn a_freeze_tries_again_at_its_second_lock() {
    for settles in [true, false] {
        let (_dir, manager, _live) = crate::command::journal::updates::tests::serving();
        manager.set_wall_clock_for_tests(|| WALL);
        manager
            .zones()
            .submit_update(update("u0", add("z", 9)), UnixSeconds::new(100))
            .unwrap();
        let key = std::rc::Rc::new(std::cell::RefCell::new(None));
        let owed_key = std::rc::Rc::clone(&key);
        crate::command::zone_files::freeze::BETWEEN_LOCKS.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                match settles {
                    true => {
                        *owed_key.borrow_mut() =
                            Some(manager.owe_refused_change_for_tests(&example(), "k0"));
                    }
                    false => {
                        let command = tadoru_core::CommandId::new(format!(
                            "records:{}:{}",
                            "ab".repeat(16),
                            "cd".repeat(16)
                        ))
                        .unwrap();
                        manager.owed.lock().unwrap().insert(
                            Some(example()),
                            crate::command::Owed::started(
                                command,
                                crate::command::Until::LaterBuild,
                            ),
                        );
                    }
                }
                LEDGER_CALLS.with(|calls| calls.set(0));
            }));
        });
        let frozen = manager.zones().freeze(
            &example(),
            tadoru_core::CommandId::new("f1").unwrap(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        );
        match settles {
            true => {
                assert!(
                    matches!(
                        frozen,
                        Ok(crate::command::zone_files::freeze::Freeze::Made(_))
                    ),
                    "{frozen:?}"
                );
                assert!(manager.owed.lock().unwrap().is_empty());
                assert!(LEDGER_CALLS.with(std::cell::Cell::get) >= 1);
                let key = key.borrow().unwrap();
                let row = manager
                    .control
                    .stored_record_change(&key, UnixSeconds::new(9_999))
                    .unwrap()
                    .unwrap();
                assert!(
                    matches!(row.result(), state::RecordResult::Settled { at: WALL, .. }),
                    "{row:?}"
                );
            }
            false => {
                let refused = frozen.expect_err("a row that a start left");
                assert!(refused.to_string().contains("owes the result"), "{refused}");
            }
        }
    }
}

/// A keyed writer of the configuration of a zone, as a test runs it.
type KeyedWriter<'a> = dyn Fn() -> Result<(), crate::CommandError> + 'a;

/// A try that the ledger disagrees with answers exactly `Barrier::Stopped`, a change of records
/// answers it with no rule of a result owed, and the keyed checkpoint, freeze and thaw keep their
/// refusal of a stopped zone under the key, so a repeat of the key gets it again.
#[test]
fn a_stop_at_the_try_is_answered_as_a_stop() {
    let owing = owing(true);
    {
        let held = owing.manager.hold_applying().unwrap();
        let barrier = held.locked().tried_barrier(&example(), &|| WALL);
        assert!(
            matches!(barrier, super::Barrier::Stopped { .. }),
            "{barrier:?}"
        );
    }
    let sent = super::super::super::tests::submission("example-test", "k7", None, "op");
    let answered = owing.manager.zones().submit_record_change(
        &sent,
        &|| UnixSeconds::new(REQUEST),
        &|| true,
        &|| UnixSeconds::new(SERIAL),
    );
    assert!(
        matches!(
            &answered,
            super::super::super::RecordChangeOutcome::Answered(
                super::super::super::RecordChangeAnswer::Again {
                    status: 503,
                    rule: None,
                    command: None,
                    ..
                }
            )
        ),
        "{answered:?}"
    );
    let by_hand = crate::command::tests::by_hand;
    let id = |name: &str| tadoru_core::CommandId::new(name).unwrap();
    let writers: [(&str, &KeyedWriter); 3] = [
        ("cp-9", &|| {
            owing
                .manager
                .zones()
                .checkpoint_keyed(
                    &example(),
                    id("cp-9"),
                    (
                        by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(130),
                )
                .map(drop)
        }),
        ("f-9", &|| {
            owing
                .manager
                .zones()
                .freeze_keyed(
                    &example(),
                    id("f-9"),
                    (
                        by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(130),
                )
                .map(drop)
        }),
        ("t-9", &|| {
            owing
                .manager
                .zones()
                .thaw_keyed(
                    &example(),
                    id("t-9"),
                    (
                        by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(130),
                    crate::command::zone_files::thaw::ThawSerial::AsWritten,
                )
                .map(drop)
        }),
    ];
    for (key, write) in writers {
        let first = write().expect_err(key);
        assert!(first.to_string().contains("stopped"), "{key}: {first}");
        let kept = owing.manager.control.get(&id(key)).unwrap();
        assert!(
            kept.as_ref()
                .is_some_and(|row| row.state == tadoru_core::CommandState::Failed),
            "{key}: {kept:?}"
        );
        let again = write().expect_err(key);
        assert!(again.to_string().contains("stopped"), "{key}: {again}");
    }
}

/// A run of each way to a generation: `submit`, `submit_on` on the revision that runs,
/// `submit_if_changed` and `apply_all`, with a note at `path`.
const GENERATIONS: [&str; 4] = ["submit", "submit_on", "submit_if_changed", "apply_all"];

/// Run a note at `path` through generation `way`, of [`GENERATIONS`].
fn generation(manager: &ConfigManager, way: &str, path: &str) {
    let note = || {
        crate::command::tests::command(
            &format!("note-{way}"),
            crate::Payload::CreateFile {
                path: std::path::PathBuf::from(path),
                content: "x\n".into(),
            },
        )
    };
    match way {
        "submit" => drop(manager.submit(note(), UnixSeconds::new(130)).unwrap()),
        "submit_on" => {
            let base = manager.generations.current().unwrap().unwrap();
            drop(
                manager
                    .submit_on(note(), base, false, UnixSeconds::new(130))
                    .unwrap(),
            );
        }
        "submit_if_changed" => drop(
            manager
                .submit_if_changed(note(), UnixSeconds::new(130))
                .unwrap(),
        ),
        "apply_all" => {
            let (outcomes, ()) = manager.apply_all(|_| Ok((vec![note()], ())), 130).unwrap();
            assert!(
                matches!(
                    outcomes.as_slice(),
                    [crate::command::CommandOutcome::Applied(_)]
                ),
                "{outcomes:?}"
            );
        }
        other => unreachable!("{other}"),
    }
}

/// Each way to a generation tries every owed result with its lock. One that the ledger
/// takes settles at the wall clock before the generation reads anything, with the head back, as
/// the revision is still the one of the row.
#[test]
fn each_generation_settles_what_a_zone_owes() {
    for way in GENERATIONS {
        let owing = owing(false);
        generation(&owing.manager, way, "notes/a.md");
        assert!(!owing.owed(), "{way}");
        assert_eq!(owing.settled_at(), Some(WALL), "{way}");
        assert!(
            matches!(
                owing.manager.head(&example()),
                Some(crate::command::journal::updates::Head::At { .. })
            ),
            "{way}: {:?}",
            owing.manager.head(&example())
        );
    }
}

/// A generation whose try finds a ledger that fails goes on and does not wait: a note and a
/// rollback run, and the zone stays held by its result.
#[test]
fn a_generation_goes_on_while_a_zone_still_owes() {
    let owing = owing(false);
    for (name, payload) in [
        ("note", crate::command::journal::updates::tests::note()),
        (
            "back",
            crate::Payload::Rollback {
                to: Revision::new(2),
            },
        ),
    ] {
        LEDGER_FAILS.with(|fails| fails.set(2));
        owing
            .manager
            .submit(
                crate::command::tests::command(name, payload),
                UnixSeconds::new(130),
            )
            .unwrap();
        LEDGER_FAILS.with(|fails| fails.set(0));
        assert!(owing.owed(), "{name}");
        assert_eq!(owing.settled_at(), None, "{name}");
        assert!(owing.manager.owed_barrier(&example()).is_some(), "{name}");
    }
}

/// `apply_all` tries every owed result before its decision reads anything.
#[test]
fn apply_all_decides_after_the_try() {
    let owing = owing(false);
    let decided = std::cell::Cell::new(false);
    owing
        .manager
        .apply_all(
            |_| {
                decided.set(true);
                assert!(!owing.owed(), "the try came first");
                Ok((Vec::new(), ()))
            },
            130,
        )
        .unwrap();
    assert!(decided.get());
    assert_eq!(owing.settled_at(), Some(WALL));
}

/// Each command of one pass of `apply_all` is its own generation, so each tries: where the try
/// that came with the lock uses up both calls of the ledger, the first generation runs with the
/// zone held, and the second tries again and settles. Review found one try for the whole pass.
#[test]
fn each_command_of_apply_all_tries_again() {
    let owing = owing(false);
    let note = |name: &str, path: &str| {
        crate::command::tests::command(
            name,
            crate::Payload::CreateFile {
                path: std::path::PathBuf::from(path),
                content: "x\n".into(),
            },
        )
    };
    LEDGER_FAILS.with(|fails| fails.set(2));
    let (outcomes, ()) = owing
        .manager
        .apply_all(
            |_| {
                assert!(owing.owed(), "the first try failed");
                Ok((vec![note("n1", "notes/a.md"), note("n2", "notes/b.md")], ()))
            },
            130,
        )
        .unwrap();
    LEDGER_FAILS.with(|fails| fails.set(0));
    assert!(
        matches!(
            outcomes.as_slice(),
            [
                crate::command::CommandOutcome::Applied(_),
                crate::command::CommandOutcome::Applied(_)
            ]
        ),
        "{outcomes:?}"
    );
    assert!(!owing.owed());
    assert_eq!(owing.settled_at(), Some(WALL));
}

/// A change of signed zones that opens between two commands of a pass stops the second before its
/// try: the ledger is not called for what the zone owes, no row is written, and the command is
/// deferred. A pass and a command that start in any state of the change try nothing, and the pass
/// decides nothing. The
/// control: once the change is gone, the next pass tries again and settles. Breaks: the try before
/// the gate in `generation`; the try with the lock in a state that bars no other writer.
#[test]
fn a_pass_tries_nothing_under_a_change_of_signed_zones() {
    use crate::command::applying::owner::State;
    use crate::command::applying::owner::tests::{STATES, hold, open_command, waits};
    let owing = owing(false);
    let note = |name: &str, path: &str| {
        crate::command::tests::command(
            name,
            crate::Payload::CreateFile {
                path: std::path::PathBuf::from(path),
                content: "x\n".into(),
            },
        )
    };
    LEDGER_FAILS.with(|fails| fails.set(2));
    crate::command::hooks::TURN_BEFORE.with(|turn| {
        *turn.borrow_mut() = Some((
            1,
            Box::new(|locked| locked.owner().put(&open_command(), Some(State::Deciding))),
        ));
    });
    let (outcomes, ()) = owing
        .manager
        .apply_all(
            |_| Ok((vec![note("n1", "notes/a.md"), note("n2", "notes/b.md")], ())),
            130,
        )
        .unwrap();
    LEDGER_FAILS.with(|fails| fails.set(0));
    assert!(
        matches!(
            outcomes.as_slice(),
            [
                crate::command::CommandOutcome::Applied(_),
                crate::command::CommandOutcome::Deferred(second)
            ] if second.as_str() == "n2"
        ),
        "{outcomes:?}"
    );
    let second = tadoru_core::CommandId::new("n2").unwrap();
    assert!(owing.manager.control.get(&second).unwrap().is_none());
    for (state, _) in STATES {
        hold(&owing.manager, Some(state));
        LEDGER_CALLS.with(|calls| calls.set(0));
        let refused = owing
            .manager
            .apply_all(
                |_| -> Result<(Vec<crate::command::Command>, ()), crate::CommandError> {
                    panic!("a pass decided while the change was open")
                },
                130,
            )
            .unwrap_err();
        assert!(waits(&refused), "{state:?}: {refused:?}");
        let refused = owing
            .manager
            .submit(note("n3", "notes/c.md"), UnixSeconds::new(130))
            .unwrap_err();
        assert!(waits(&refused), "{state:?}: {refused:?}");
        assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{state:?}");
    }
    assert!(owing.owed());
    assert_eq!(owing.settled_at(), None);
    hold(&owing.manager, None);
    owing
        .manager
        .apply_all(|_| Ok((Vec::new(), ())), 130)
        .unwrap();
    assert_eq!(owing.settled_at(), Some(WALL));
}

/// The try of a generation names the manager whose lock it was made under, and a generation of
/// another manager does not take it, in every build.
#[test]
#[should_panic(expected = "another manager")]
fn a_try_of_one_manager_runs_no_generation_of_another() {
    let (_one, first, _) = crate::command::journal::updates::tests::serving();
    let (_two, second, _) = crate::command::journal::updates::tests::serving();
    let mut tried = first.hold_applying_tried().unwrap();
    let _ = second.apply_locked(
        tried.generation().unwrap(),
        crate::command::tests::command("note", crate::command::journal::updates::tests::note()),
        tadoru_core::Again::Never,
        130,
    );
}

/// A crash right after the try of a generation wrote the ledger, before the generation staged
/// anything: the command has no row, the revision is the one before, and the next start owes
/// nothing for the result and serves the head. Review found the old test running the generation
/// to its end before the restart.
#[test]
fn a_generation_whose_try_crashes_after_the_ledger() {
    let owing = owing(false);
    let before = owing.manager.generations.current().unwrap();
    super::CRASH_AFTER.with(|crash| crash.set(Some(super::TryStep::Ledger)));
    super::CRASH_UNWINDS.with(|unwinds| unwinds.set(true));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owing.manager.submit(
            crate::command::tests::command("note", crate::command::journal::updates::tests::note()),
            UnixSeconds::new(130),
        )
    }));
    super::CRASH_UNWINDS.with(|unwinds| unwinds.set(false));
    assert!(crashed.is_err(), "the try crashed");
    assert_eq!(owing.settled_at(), Some(WALL));
    let note = crate::command::tests::id("note");
    assert!(owing.manager.control.get(&note).unwrap().is_none());
    assert_eq!(owing.manager.generations.current().unwrap(), before);
    let Owing {
        _dir: dir, manager, ..
    } = owing;
    drop(manager);
    let (manager, _live, _) = crate::command::journal::updates::tests::restarted(&dir);
    assert!(
        manager
            .recover(UnixSeconds::new(195))
            .unwrap()
            .owed_records
            .is_empty()
    );
    assert!(manager.owed_barrier(&example()).is_none());
    assert!(
        matches!(
            manager.head(&example()),
            Some(crate::command::journal::updates::Head::At { .. })
        ),
        "{:?}",
        manager.head(&example())
    );
    assert_eq!(manager.generations.current().unwrap(), before);
}

/// Note zone `id` due for the room of the set, which a tick checkpoints whatever its limits say.
fn due_for_room(manager: &ConfigManager, id: &zone::ZoneId) {
    crate::note_due_for_tests(manager, id);
    manager
        .checkpoints
        .lock()
        .unwrap()
        .due
        .get_mut(id)
        .unwrap()
        .why = crate::command::zone_files::checkpoint::Why::Room;
}

/// The tick of the checkpoints tries every owed result right after its lock, as every generation
/// does: another zone that owes a result and is due too settles at the wall clock and
/// is not refused, and the zone due longest takes its checkpoint in the same tick. Review found
/// the try after the reads of the tick, and that zone refused there.
#[test]
fn the_tick_tries_every_owed_result_right_after_its_lock() {
    let (_dir, manager, _live) = crate::command::journal::updates::tests::serving();
    manager.set_wall_clock_for_tests(|| WALL);
    crate::command::journal::updates::tests::add_room_zone(&manager);
    manager
        .zones()
        .submit_update(update("u0", add("z", 9)), UnixSeconds::new(100))
        .unwrap();
    manager
        .zones()
        .submit_update(
            crate::command::journal::updates::tests::other_command("o0", 6),
            UnixSeconds::new(101),
        )
        .unwrap();
    let other = zone::ZoneId::new("other-test").unwrap();
    let key = manager.owe_refused_change_for_tests(&other, "k1");
    due_for_room(&manager, &example());
    due_for_room(&manager, &other);
    let ticked = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(130),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ticked, Some((zone, Ok(crate::command::zone_files::checkpoint::Checkpointed::Made(_)))) if *zone == example()),
        "{ticked:?}"
    );
    assert!(manager.owed_barrier(&other).is_none());
    let row = manager
        .control
        .stored_record_change(&key, UnixSeconds::new(9_999))
        .unwrap()
        .unwrap();
    assert!(
        matches!(row.result(), state::RecordResult::Settled { at: WALL, .. }),
        "{row:?}"
    );
    assert!(
        !manager
            .checkpoints
            .lock()
            .unwrap()
            .failed
            .contains_key(&other),
        "the zone that owed was not refused"
    );
}

/// The checkpoint with the server stopped checks again that no server runs right after it takes
/// the lock, before it tries anything: a writer that publishes while it waits for the lock leaves
/// the ledger, the stopped zones and the generations as they were. Review found the try of other
/// zones before that check.
#[test]
fn a_checkpoint_with_the_server_stopped_tries_nothing_once_a_server_runs() {
    let owing = owing(false);
    let owed = owing
        .manager
        .owed
        .lock()
        .unwrap()
        .get(&Some(example()))
        .cloned()
        .unwrap();
    let live = Arc::new(Live::starting());
    let stopped = ConfigManager::open(&crate::command::tests::roots_of(&owing._dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    stopped.set_wall_clock_for_tests(|| WALL);
    // Another zone than the checkpoint names owes the result, so only the try would settle it.
    stopped.owed.lock().unwrap().insert(Some(example()), owed);
    let before = stopped.generations.current().unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let answer = std::thread::scope(|scope| {
        let waits = scope.spawn(|| {
            let barrier = Arc::clone(&barrier);
            crate::command::zone_files::checkpoint::BEFORE_STOPPED_LOCK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    barrier.wait();
                    barrier.wait();
                }));
            });
            stopped.stopped().checkpoint_with_server_stopped(
                &zone::ZoneId::new("other-test").unwrap(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(130),
            )
        });
        barrier.wait();
        let mut snapshot = (*live.snapshot()).clone();
        snapshot.revision = Revision::new(7);
        live.publish(snapshot);
        barrier.wait();
        waits.join().unwrap()
    });
    let error = answer.unwrap_err().to_string();
    assert!(error.contains("serves a server"), "{error}");
    assert_eq!(owing.settled_at(), None, "the row stays pending");
    assert!(stopped.owed.lock().unwrap().contains_key(&Some(example())));
    assert!(stopped.locked_for_tests(|locked| locked.zone_book().stops_empty_for_tests()));
    assert_eq!(stopped.generations.current().unwrap(), before);
}

/// A due zone that the try of the tick stops is answered as stopped: the tick reads nothing of
/// it and records no failure of a checkpoint. Review found the stopped zone read for its trigger
/// and kept as a failure.
#[test]
fn the_tick_reads_nothing_of_a_zone_that_its_try_stops() {
    let owing = owing(true);
    due_for_room(&owing.manager, &example());
    crate::command::zone_files::checkpoint::TRIGGER_READS.with(|reads| reads.set(0));
    let ticked = owing.manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(130),
        std::time::Instant::now(),
        false,
    );
    let Some((zone, Err(error))) = &ticked else {
        panic!("{ticked:?}");
    };
    assert_eq!(*zone, example());
    assert!(error.to_string().contains("stopped"), "{error}");
    assert_eq!(
        crate::command::zone_files::checkpoint::TRIGGER_READS.with(std::cell::Cell::get),
        0
    );
    let checkpoints = owing.manager.checkpoints.lock().unwrap();
    assert!(!checkpoints.failed.contains_key(&example()));
    assert!(!checkpoints.due.contains_key(&example()));
}
