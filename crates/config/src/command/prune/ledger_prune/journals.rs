//! The ledger arm against real journals and ACME records: what the prune of the ledger leaves for
//! the lost rule, the recovery and a repeat of an id.

#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use tadoru_core::acme::{AcmeOutcome, acme_id};
use tadoru_core::{ChangeOrigin, CommandId};

use super::tests::past_hold;
use super::*;
use crate::command::journal::acme::AcmeRecord;
use crate::command::journal::updates::tests::{add, command, journal, restarted, serving_with};
use crate::command::tests::{id, manager};
use crate::command::{Command, ConfigManager, Payload};

const DAY: i64 = 24 * 60 * 60;

fn batch(manager: &ConfigManager, wall: i64, at: Instant) -> Result<usize, PruneFailure> {
    manager
        .one_batch_at(ConfigManager::ledger_batch, &|| wall, &|| at)
        .unwrap()
        .outcome
}

/// Two updates of `example.test` at 200 and 201, stamped by a first batch and pruned past the
/// start hold: the manager, the length of the journal after the first, and the place of the second.
fn pruned() -> (tempfile::TempDir, ConfigManager, u64, state::JournalPlace) {
    let (dir, manager, _live) = serving_with(|manager| manager);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let short = std::fs::metadata(journal(&dir)).unwrap().len();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    let place = manager.control.places_of(&id("u2")).unwrap()[0];
    let start = Instant::now();
    assert_eq!(batch(&manager, 201, start), Ok(0));
    assert_eq!(batch(&manager, 201 + 8 * DAY, past_hold(start)), Ok(2));
    (dir, manager, short, place)
}

/// After a prune of two updates, their rows and places are gone and `journal_highest` keeps the
/// sequence of the second. A new update takes the next sequence, not a freed one. A restart with
/// the journal whole replays it, claims no command and makes none. Break: a prune that deletes
/// `journal_highest` with the places.
#[test]
fn a_pruned_update_leaves_the_highest_sequence_and_the_journal_replays() {
    let (dir, manager, _, place) = pruned();
    for gone in ["u1", "u2"] {
        assert_eq!(manager.control.get(&id(gone)).unwrap(), None, "{gone}");
        assert!(manager.control.places_of(&id(gone)).unwrap().is_empty());
    }
    let highest = manager.control.highest_sequence(place.journal).unwrap();
    assert_eq!(highest, Some(place.sequence));
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(300))
        .unwrap();
    let next = manager.control.places_of(&id("u3")).unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].journal, place.journal);
    assert_eq!(next[0].sequence, place.sequence + 1, "no freed place");
    let commands = manager
        .control
        .audit(UnixSeconds::new(0), 1_000)
        .unwrap()
        .len();
    drop(manager);

    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(manager.control.unfinished().unwrap().is_empty());
    assert_eq!(
        manager
            .control
            .audit(UnixSeconds::new(0), 1_000)
            .unwrap()
            .len(),
        commands
    );
}

/// After the prune, a journal cut short below the highest sequence that the ledger keeps reads as
/// lost at the next start, though the place of its last transaction is gone with its command.
/// Break: the same prune that deletes `journal_highest`.
#[test]
fn a_journal_cut_short_after_a_prune_reads_as_lost() {
    let (dir, manager, short, _) = pruned();
    drop(manager);
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(usize::try_from(short).unwrap());
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("does not reach sequence 2"),
        "{}",
        replayed.stopped[0].1
    );
}

pub(super) const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
pub(super) const OWNER: &str = "_acme-challenge.example.test.";

/// A manager that serves `example.test` and orders a certificate of it with dns-01.
pub(super) fn acme_serving() -> (
    tempfile::TempDir,
    ConfigManager,
    std::sync::Arc<settings::live::Live>,
) {
    let (dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    let file = |path: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.into(),
    };
    let change = |name: &str, payload: Payload| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager.submit(command, UnixSeconds::new(150)).unwrap();
    };
    change(
        "add-zone",
        Payload::Batch(vec![
            file(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file(
                "zones/example-test/records.zone",
                crate::command::tests::ZONE_RECORDS,
            ),
        ]),
    );
    change(
        "acme-node",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                .into(),
        },
    );
    (dir, manager, live)
}

pub(super) fn try_add(
    manager: &ConfigManager,
    live: &settings::live::Live,
    add: &CommandId,
    now: i64,
) -> AcmeOutcome {
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    manager
        .zones()
        .submit_acme_record(record, add.clone(), UnixSeconds::new(now))
}

fn repeat(manager: &ConfigManager, add: &CommandId) -> Option<AcmeOutcome> {
    manager
        .zones()
        .answer_acme_repeat(add, "example-test", OWNER, VALUE)
}

/// An ACME add that the task retries with its id answers from its row across a prune and a
/// recovery: a held add, 8 days of real time later; an add refused before its append, which let
/// itself go, 6 days later; and the same add a minute later with a wall clock 8 days ahead, which
/// the frame does not read. The last two run inside the start hold; the test below holds a refused
/// add past it. Break: a prune that takes a held add.
#[test]
fn an_acme_add_retried_with_its_id_answers_from_its_row() {
    let start = Instant::now();
    let (dir, manager, live) = acme_serving();
    let held = acme_id();
    assert_eq!(try_add(&manager, &live, &held, 200), AcmeOutcome::Applied);
    let later = start + Duration::from_secs((8 * DAY).unsigned_abs());
    assert_eq!(batch(&manager, 200, start), Ok(0));
    assert_eq!(batch(&manager, 200 + 8 * DAY, later), Ok(0));
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(repeat(&manager, &held), Some(AcmeOutcome::Applied));
    drop(manager);

    for (label, wall, real) in [
        (
            "6 days",
            6 * DAY,
            Duration::from_secs((6 * DAY).unsigned_abs()),
        ),
        ("a step of 8 days", 8 * DAY, Duration::from_secs(60)),
    ] {
        let (dir, manager, live) = acme_serving();
        assert_eq!(batch(&manager, 200, start), Ok(0), "{label}");
        let freeze = manager.zones().freeze(
            &zone::ZoneId::new("example-test").unwrap(),
            id("freeze-1"),
            (
                ChangeOrigin::Api {
                    user: String::from("operator"),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        );
        assert!(freeze.is_ok(), "{label}: {freeze:?}");
        let refused = acme_id();
        let first = try_add(&manager, &live, &refused, 200);
        assert!(
            matches!(first, AcmeOutcome::RefusedRetry(_)),
            "{label}: {first:?}"
        );
        assert!(!manager.control.acme_entry(&refused).unwrap().unwrap().1);
        assert_eq!(batch(&manager, 200 + wall, start + real), Ok(0), "{label}");
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        assert_eq!(repeat(&manager, &refused), Some(first), "{label}");
    }
}

/// A repeat of a real ACME add. The frame is set while the wall clock reads 8 days behind. At real
/// day 1, still behind, the add is refused while the zone is frozen, and a batch stamps it 10 s
/// later; a minute later the wall clock is right. Past the start hold, a minute before 7 days of
/// real time after the add, the repeat answers from its row with the first answer, and a second
/// past 7 days and 1 hour after its stamp the row goes. Breaks: the cutoff by the wall clock, which
/// takes the row once the clock is right, and the cutoff by the time of finish.
#[test]
fn an_acme_add_refused_under_a_clock_behind_answers_for_7_days() {
    let start = Instant::now();
    let real = |seconds: i64| start + Duration::from_secs(seconds.unsigned_abs());
    let behind = 200 - 8 * DAY;
    let (_dir, manager, live) = acme_serving();
    assert_eq!(batch(&manager, behind, start), Ok(0));
    let freeze = manager.zones().freeze(
        &zone::ZoneId::new("example-test").unwrap(),
        id("freeze-1"),
        (
            ChangeOrigin::Api {
                user: String::from("operator"),
            },
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(behind + DAY),
    );
    assert!(freeze.is_ok(), "{freeze:?}");
    let refused = acme_id();
    let first = try_add(&manager, &live, &refused, behind + DAY);
    assert!(matches!(first, AcmeOutcome::RefusedRetry(_)), "{first:?}");
    assert_eq!(batch(&manager, behind + DAY + 10, real(DAY + 10)), Ok(0));
    let minute_before = DAY + 7 * DAY - 60;
    assert_eq!(
        batch(&manager, 200 + minute_before, real(minute_before)),
        Ok(0)
    );
    assert_eq!(repeat(&manager, &refused), Some(first));
    let past = DAY + 10 + 7 * DAY + 3_600 + 1;
    assert_eq!(batch(&manager, 200 + past, real(past)), Ok(1));
    assert_eq!(manager.control.get(&refused).unwrap(), None);
}

/// A removal that finished 3 days after its add, whose add the prune took, answers its repeat from
/// its row, and the TXT set stays as the removal left it. Break: a repeat that follows `removes` to
/// the add that went.
#[test]
fn a_finished_removal_whose_add_went_answers_its_repeat() {
    let start = Instant::now();
    let (_dir, manager, live) = acme_serving();
    let add = acme_id();
    assert_eq!(try_add(&manager, &live, &add, 200), AcmeOutcome::Applied);
    assert_eq!(batch(&manager, 200, start), Ok(0));
    let owner = dns_proto::Name::from_text(OWNER).unwrap();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let removal = || AcmeRecord::remove(zone.clone(), owner.clone(), VALUE, add.clone()).unwrap();
    let removed = acme_id();
    let at = 200 + 3 * DAY;
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(removal(), removed.clone(), UnixSeconds::new(at)),
        AcmeOutcome::Applied
    );
    let served = live.load().revision;
    let days = |days: i64| start + Duration::from_secs((days * DAY).unsigned_abs());
    assert_eq!(batch(&manager, at, days(3)), Ok(0));
    assert_eq!(batch(&manager, 200 + 8 * DAY, days(8)), Ok(1));
    assert_eq!(manager.control.get(&add).unwrap(), None);
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(removal(), removed, UnixSeconds::new(200 + 8 * DAY)),
        AcmeOutcome::Applied
    );
    assert_eq!(live.load().revision, served);
}
