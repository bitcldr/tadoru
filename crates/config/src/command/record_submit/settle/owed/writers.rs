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
const WRITERS: [&str; 3] = ["update", "acme", "record change"];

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
    let manager = &owing.manager;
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
        _ => panic!("no writer {writer}"),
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
