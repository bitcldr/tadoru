//! Each writer of a journal tries what its zone owes right after it takes the lock of the applier
//! (task 7a3 of `07-zone-types.md`): a result that the ledger takes then lets the writer go on, one
//! that the ledger does not take refuses the writer as the barrier did, and one that the ledger
//! disagrees with stops the zone, and the writer answers as for a stopped zone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::{LEDGER_CALLS, LEDGER_FAILS, TRIED_UNDER_LOCK};
use crate::ConfigManager;
use crate::command::updates::tests::{add, command as update};
use crate::live::Live;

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
    let (dir, manager, live) = crate::command::updates::tests::serving();
    manager.set_wall_clock_for_tests(|| WALL);
    let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n";
    manager
        .submit(
            crate::command::tests::command(
                "acme-node",
                crate::Payload::ReplaceFile {
                    path: std::path::PathBuf::from(crate::node::FILE),
                    content: node.into(),
                },
            ),
            100,
        )
        .unwrap();
    manager
        .submit_update(update("u0", add("z", 9)), 101)
        .unwrap();
    let key = manager.owe_refused_change_for_tests(&example(), "k0");
    if stops {
        let row = manager
            .control
            .stored_record_change(&key, 130)
            .unwrap()
            .unwrap();
        manager
            .control
            .settle_record_change(&key, row.command(), 125, |_| {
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
            .stored_record_change(&self.key, 9_999)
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
            .stopped
            .lock()
            .unwrap()
            .contains_key(&example())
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
            .submit_update(update("u7", add("w", 3)), 130)
            .map(drop)
            .map_err(|error| words(&error)),
        "acme" => {
            let record =
                crate::command::acme::AcmeRecord::add(&owing.live.load(), "example.test", VALUE)
                    .unwrap();
            match manager.submit_acme_record(record, crate::command::acme::acme_id(), 130) {
                crate::command::acme::AcmeOutcome::Applied => Ok(()),
                crate::command::acme::AcmeOutcome::RefusedRetry(words)
                | crate::command::acme::AcmeOutcome::Unsettled(words) => Err(words),
                other => Err(format!("{other:?}")),
            }
        }
        "record change" => {
            let sent = super::super::super::tests::submission("example-test", "k7", None, "op");
            match manager.submit_record_change(&sent, &|| REQUEST, &|| true, &|| SERIAL) {
                super::super::super::RecordChangeOutcome::Answered(
                    super::super::super::RecordChangeAnswer::Stored(stored),
                ) if stored.status == 200 => Ok(()),
                super::super::super::RecordChangeOutcome::Answered(
                    super::super::super::RecordChangeAnswer::Again { detail, .. },
                ) => Err(detail),
                other => Err(format!("{other:?}")),
            }
        }
        "checkpoint" => match manager.checkpoint(id, by_hand(), 130) {
            Ok(crate::command::checkpoint::Checkpointed::Made(_)) => Ok(()),
            Ok(other) => Err(format!("{other:?}")),
            Err(error) => Err(words(&error)),
        },
        "freeze" => match manager.freeze(
            id,
            tadoru_core::CommandId::new("f7").unwrap(),
            by_hand(),
            130,
        ) {
            Ok(crate::command::freeze::Freeze::Made(_)) => Ok(()),
            Ok(other) => Err(format!("{other:?}")),
            Err(error) => Err(words(&error)),
        },
        // The zone is not frozen, so a thaw that goes past its barrier answers so.
        "thaw" => manager
            .thaw(
                id,
                tadoru_core::CommandId::new("t7").unwrap(),
                by_hand(),
                130,
                crate::command::thaw::ThawSerial::AsWritten,
            )
            .map(drop)
            .map_err(|error| words(&error)),
        _ => {
            // The lock file of the prune, which the start of a server makes. The journal of the
            // zone has nothing to drop, so the prune answers nothing either way.
            state::prune_lock::PruneLock::make(&owing._dir.path().join("state")).unwrap();
            manager.run_one_due_prune(std::time::Instant::now(), false);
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
        .submit_update_while(update("u7", add("w", 3)), 130, &wanted, &|| 130)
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
        .checkpoint_with_server_stopped(&example(), crate::command::tests::by_hand(), 130)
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
        let (_dir, manager, _live) = crate::command::updates::tests::serving();
        manager.set_wall_clock_for_tests(|| WALL);
        manager
            .submit_update(update("u0", add("z", 9)), 100)
            .unwrap();
        let key = std::rc::Rc::new(std::cell::RefCell::new(None));
        let owed_key = std::rc::Rc::clone(&key);
        crate::command::freeze::BETWEEN_LOCKS.with(|hook| {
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
                        manager
                            .owed
                            .lock()
                            .unwrap()
                            .insert(Some(example()), crate::command::Owed::Started { command });
                    }
                }
                LEDGER_CALLS.with(|calls| calls.set(0));
            }));
        });
        let frozen = manager.freeze(
            &example(),
            tadoru_core::CommandId::new("f1").unwrap(),
            crate::command::tests::by_hand(),
            200,
        );
        match settles {
            true => {
                assert!(
                    matches!(frozen, Ok(crate::command::freeze::Freeze::Made(_))),
                    "{frozen:?}"
                );
                assert!(manager.owed.lock().unwrap().is_empty());
                assert!(LEDGER_CALLS.with(std::cell::Cell::get) >= 1);
                let key = key.borrow().unwrap();
                let row = manager
                    .control
                    .stored_record_change(&key, 9_999)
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
/// refusal of a stopped zone under the key, so a repeat of the key gets it again (R73F-004).
#[test]
fn a_stop_at_the_try_is_answered_as_a_stop() {
    let owing = owing(true);
    {
        let _held = owing.manager.hold_applying().unwrap();
        let barrier = owing.manager.tried_barrier(&example(), &|| WALL);
        assert!(
            matches!(barrier, super::Barrier::Stopped { .. }),
            "{barrier:?}"
        );
    }
    let sent = super::super::super::tests::submission("example-test", "k7", None, "op");
    let answered = owing
        .manager
        .submit_record_change(&sent, &|| REQUEST, &|| true, &|| SERIAL);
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
                .checkpoint_keyed(&example(), id("cp-9"), by_hand(), 130)
                .map(drop)
        }),
        ("f-9", &|| {
            owing
                .manager
                .freeze_keyed(&example(), id("f-9"), by_hand(), 130)
                .map(drop)
        }),
        ("t-9", &|| {
            owing
                .manager
                .thaw_keyed(
                    &example(),
                    id("t-9"),
                    by_hand(),
                    130,
                    crate::command::thaw::ThawSerial::AsWritten,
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
