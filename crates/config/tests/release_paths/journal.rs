//! The paths of the writers of the journal that cross their hooks (`command::journal::hooks`):
//! an update, an expiry sweep, a change of records and a start that cuts a torn append, each
//! with every hook its fallback.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::{
    ChangeOrigin, Command, CommandError, CommandId, ConfigManager, ExpiryOutcome, Payload,
    SweepFinished, SweepRecorded,
};
use tadoru_core::UnixSeconds;
use zone_store::zone_clock::{Reading, Reliance, Sample, SharedClock, ZoneClock};

use config::command::record_change::{CallerId, IdempotencyKey, QuotaScope, RecordSubmission};
use config::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome, RecordRepeat};

use super::roots_in;

/// The time of the zone clock of a sweep, 2027-03-01, past the expiry time of `old`.
const CLOCK: u64 = 1_803_859_200;

/// The zone of the tests.
fn zone() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// The operator at the command line.
fn operator() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("operator"),
    }
}

/// A manager over a new server in `dir` that serves `example.test`, which `192.0.2.1` may update
/// and whose record `old` expires on 2027-01-01.
fn serving(dir: &std::path::Path) -> (ConfigManager, Arc<settings::live::Live>) {
    serving_with(dir, None)
}

/// [`serving`], with `commit` run at each publish of the zones where it is given.
fn serving_with(
    dir: &std::path::Path,
    commit: Option<Box<dyn settings::live::ZonesCommitted>>,
) -> (ConfigManager, Arc<settings::live::Live>) {
    let roots = roots_in(dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(settings::live::Live::starting());
    let mut manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    if let Some(commit) = commit {
        manager = manager.with_zones_commit(commit);
    }
    let meta = "name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n\
                query_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                [[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                names = [\"example.test\", \"*.example.test\"]\ntypes = [\"*\"]\n";
    let records = "$TTL 300\n\
                   @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                   @  IN NS  ns.example.test.\n\
                   ns IN A   192.0.2.1\n\
                   old 60 IN A 192.0.2.10 ;expires=2027-01-01T00:00:00Z\n";
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/example-test/{name}")),
        content: content.to_owned(),
    };
    manager
        .submit(
            Command {
                id: CommandId::new("add-zone").unwrap(),
                origin: operator(),
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Batch(vec![
                    file("zone.toml", meta),
                    file("records.zone", records),
                ]),
            },
            UnixSeconds::new(100),
        )
        .unwrap();
    (manager, live)
}

/// An update of `example.test` from `192.0.2.1` that adds `label.example.test A 192.0.2.9`.
fn add_host(name: &str, label: &[u8]) -> Command {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.push(u8::try_from(label.len()).unwrap());
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
    Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::DynamicUpdate {
            zone: zone().as_str().into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone(),
            update: dns_proto::Update::parse(&bytes).unwrap().into_owned(),
            sender: zone::Sender::new(
                std::net::IpAddr::from([192, 0, 2, 1]),
                zone::Transport::Stream,
            ),
            transport: tadoru_core::Transport::Tcp,
        },
    }
}

/// A zone clock at [`CLOCK`], in `dir`.
fn clock_in(dir: &std::path::Path) -> SharedClock {
    let reading = Reading::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(CLOCK),
        Duration::from_secs(1_000),
    );
    let (clock, _) = ZoneClock::start(dir, reading, Reliance::Nothing);
    SharedClock::new(
        clock,
        move || Sample::Coherent(reading),
        |_| tadoru_core::Clock::Synchronized,
    )
}

/// The start of a server over `dir` at `now`: an open, the recovery, and the replay of the running
/// revision, published into a live of its own. The manager comes back with what the replay did.
fn started(dir: &std::path::Path, now: i64) -> (ConfigManager, config::Replayed) {
    let live = Arc::new(settings::live::Live::starting());
    let manager = ConfigManager::open(&roots_in(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let replayed = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    (manager, replayed)
}

/// A save of a zone, an update, an expiry sweep, and a start over a journal that ends in a torn
/// append cross the hooks of the writers of the journal (`command::journal::hooks`): the check
/// of a generation against its files alone (`updates::files_alone`), the id of a sweep, the steps
/// before its row and after its publish, its crash points, the faults of its row, of its append
/// and of its finish (`sweep`), the step after the heads of a start (`recovery::after_heads`) and
/// the fault of the cut of the torn append (`updates::start_cut_fails`). With each fallback, the
/// save serves the zone, the sweep removes the expired record and is activated, and the start
/// cuts the torn append and stops no zone.
/// The settle of a sweep that failed after its row (`sweep::settle_fails`) and the hooks of the
/// settlement of a row left pending (`recovery::before_settle`, `settle_fails`,
/// `record_read_fails`) have tests of their own below. The read of whose journal each row names
/// and the finish of the journals of the rows at a start (`recovery::journals_of_fails`,
/// `finish_fails`) need a change of records, which the test of the cut change makes.
/// The record of the highest place of a sweep whose finish failed twice (`sweep::place_refused`)
/// has a test of its own below, with a ledger that refuses the finish.
/// Break: a fallback of `files_alone` that gives an error fails the save, one of `crash_after`
/// that gives a reason fails the sweep, one of `finish_refused` that gives an error leaves the
/// sweep `Received`, and one of `start_cut_fails` that gives an error stops the zone at the start.
#[test]
fn a_save_an_update_a_sweep_and_a_start_go_through_the_fallbacks_of_the_journal_writers() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving(dir.path());
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(200))
        .unwrap();
    let clock_dir = tempfile::tempdir().unwrap();
    let swept = manager.zones().submit_record_expiry(
        &zone(),
        &clock_in(clock_dir.path()),
        UnixSeconds::new(300),
    );
    let ExpiryOutcome::Removed {
        removed, finished, ..
    } = swept
    else {
        panic!("the sweep removes the expired record: {swept:?}");
    };
    assert_eq!(removed, 1);
    assert_eq!(finished, SweepFinished::Activated);
    drop(manager);

    // A torn append past the last whole frame, as a crash in the middle of an append leaves it.
    let journal = dir.path().join("state/zones/example-test/updates.jnl");
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&journal, &bytes).unwrap();
    let (_, replayed) = started(dir.path(), 400);
    assert_eq!(replayed.cut, vec![zone()], "{:?}", replayed.stopped);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
}

/// The change of records `key` of `example.test` that adds `label.example.test A 192.0.2.9`.
fn add_record(key: &str, label: &str) -> RecordSubmission {
    let name = format!("{label}.example.test.");
    let lists = zone::Lists {
        add: vec![zone::Sent {
            item: zone::Add {
                item: zone::Item::new(
                    dns_proto::Name::from_text(&name).unwrap(),
                    dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                ),
                lifetime: None,
            },
            text: format!("{name} IN A 192.0.2.9"),
        }],
        ..zone::Lists::default()
    };
    RecordSubmission::new(
        zone(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new(key).unwrap(),
        lists,
        None,
        (
            String::from("operator"),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        QuotaScope::Shared,
    )
    .unwrap()
}

/// Whether the change `submission` at `now` through `manager` is stored with `200`.
fn applied(manager: &ConfigManager, submission: &RecordSubmission, now: i64) -> bool {
    match manager.zones().submit_record_change(
        submission,
        &|| UnixSeconds::new(now),
        &|| true,
        &|| UnixSeconds::new(now),
    ) {
        RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) => stored.status == 200,
        other => panic!("the change is answered: {other:?}"),
    }
}

/// Whether the change `submission` is settled in the ledger with its stored `200`, as a repeat
/// of the request before the lock reads it.
fn stored(manager: &ConfigManager, submission: &RecordSubmission, now: i64) -> bool {
    matches!(
        manager.zones().record_repeat(submission, UnixSeconds::new(now)),
        RecordRepeat::Settled(RecordChangeAnswer::Stored(stored)) if stored.status == 200
    )
}

/// Run `sql` on the state database of the server in `dir`, through a connection of its own, as
/// a fault of the ledger: a trigger that refuses a write, made or dropped.
fn on_the_ledger(dir: &std::path::Path, sql: &str) {
    let connection = rusqlite::Connection::open(dir.join("state").join(state::STATE_FILE)).unwrap();
    connection.busy_timeout(Duration::from_secs(10)).unwrap();
    connection.execute_batch(sql).unwrap();
}

/// The highest place that the ledger of the server in `dir` holds as a witness, over every journal.
fn highest_witnessed(dir: &std::path::Path) -> i64 {
    let connection = rusqlite::Connection::open(dir.join("state").join(state::STATE_FILE)).unwrap();
    connection
        .query_row(
            "SELECT coalesce(max(sequence), 0) FROM journal_highest",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Two changes of records, the first of a zone with no journal of a record route yet, an update
/// past them and a start cross the hooks of a change of records and of the try of what a zone
/// owes (`command::journal::hooks::submit`, `owed`): the zone that a change planned, the step
/// before the admission of a row, the step before the start of a landing, its crash points, the
/// place that its append aims at, whether its version stays known, the step after the version, the
/// faults of its settlement, and whether the try of each writer held the lock of the applier. With
/// each fallback, each change is stored with `200`, the update takes the zone, and the start
/// reads whose journal each row names (`recovery::journals_of_fails`), finishes the journals of
/// the rows (`recovery::finish_fails`) and stops no zone.
/// The witness of an owed `applied` (`submit::witness_fails`), the crash after it, and the try of
/// an owed result (`owed::ledger_call`, `warned`, `crashes_after`) have a test of their own below,
/// with a ledger that refuses the settlement.
/// Not reached: the steps of the try of a result with no version known (`owed::after_try_version`,
/// `after_row_read`), and the read of the places of a command whose row is gone
/// (`owed::places_fail`). A change whose running revision moves before its serial is read refuses
/// with `503` ("revision N runs, and the change read revision M"), and its publish holds the live
/// while the callback of the commit runs, so no public call takes the version from it. The row of
/// a key goes only by the prune of the audit, past the window of an owed result, or by a delete
/// that the triggers of the ledger refuse while its command runs.
/// Break: a fallback of `crash_after` that gives a detail fails the change, one of `aimed` that
/// moves the place makes the journal refuse the append, one of `version_kept` that says no owes
/// the result, one of `fails_before` that gives an error owes the result, and one of
/// `finish_fails` or of `journals_of_fails` that gives an error stops the zone at the start.
#[test]
fn two_changes_of_records_and_a_start_go_through_the_fallbacks_of_the_record_route() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving(dir.path());
    assert!(applied(&manager, &add_record("k1", "r1"), 200));
    assert!(applied(&manager, &add_record("k2", "r2"), 300));
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(400))
        .unwrap();
    drop(manager);
    let (_, replayed) = started(dir.path(), 500);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.cut.is_empty(), "{:?}", replayed.cut);
}

/// A sweep of a zone with no journal, whose place of the journal holds a link to nothing, so its
/// first journal cannot be made, settles its row `failed` after the row of the ledger
/// (`command::journal::hooks::sweep::settle_fails`). With the fallback, the ledger takes the
/// settlement, and the outcome says so with the reason.
/// Break: a fallback of `settle_fails` that gives an error leaves the row `Received`.
#[test]
fn a_sweep_whose_journal_cannot_be_made_settles_its_row_through_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving(dir.path());
    let journal = dir.path().join("state/zones/example-test/updates.jnl");
    assert!(
        !journal.exists(),
        "a zone that took no update has no journal"
    );
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nothing"), &journal).unwrap();
    let clock_dir = tempfile::tempdir().unwrap();
    let swept = manager.zones().submit_record_expiry(
        &zone(),
        &clock_in(clock_dir.path()),
        UnixSeconds::new(300),
    );
    let ExpiryOutcome::Failed { reason, recorded } = swept else {
        panic!("the sweep fails: {swept:?}");
    };
    assert!(reason.contains("holds no journal"), "{reason}");
    assert_eq!(recorded, SweepRecorded::Failed, "{reason}");
}

/// A change of records whose publish panics, after its frame is appended and synced and before
/// its settlement, leaves its row pending, and the next start settles it from the journal: it reads
/// whose journal the row names, settles the row by the ledger with the version of the records read
/// from the record of the revision, and stores the answer (`command::journal::hooks::recovery`:
/// `journals_of_fails`, `before_settle`, `settle_fails`, `record_read_fails`). With each fallback,
/// the same request sent again after the start is answered with the stored `200`.
/// Break: a fallback of `settle_fails` that says yes, or of `record_read_fails` that gives an
/// error, leaves the row pending, so the request sent again is not answered from a stored row.
#[test]
fn a_change_of_records_cut_by_a_panic_is_settled_at_the_next_start_through_the_fallbacks() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let armed = Arc::new(AtomicBool::new(false));
    let panics = Arc::clone(&armed);
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving_with(
        dir.path(),
        Some(Box::new(move |_: &Arc<zone::Zones>| {
            if panics.swap(false, Ordering::SeqCst) {
                panic!("the publish of the zones panics, as a crash there would stop it");
            }
        })),
    );
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(150))
        .unwrap();
    armed.store(true, Ordering::SeqCst);
    let sent = add_record("k1", "r1");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_record_change(&sent, &|| UnixSeconds::new(200), &|| true, &|| {
                UnixSeconds::new(200)
            })
    }));
    assert!(
        !armed.load(Ordering::SeqCst),
        "the publish of the change ran"
    );
    drop(manager);

    let (manager, replayed) = started(dir.path(), 300);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(stored(&manager, &sent, 400), "the start stored the answer");
}

/// A sweep whose two finishes the ledger refuses, as a ledger that fails there, records the place
/// of its frame alone (`command::journal::hooks::sweep::place_refused`), and its outcome says that
/// the next start finishes it. With the fallback, the ledger takes the place.
/// Break: a fallback of `place_refused` that gives an error makes the sweep `Unwitnessed`.
#[test]
fn a_sweep_whose_finish_the_ledger_refuses_records_its_place_through_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving(dir.path());
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(200))
        .unwrap();
    on_the_ledger(
        dir.path(),
        "CREATE TRIGGER release_test_no_finish BEFORE UPDATE OF state ON commands \
         WHEN OLD.id LIKE 'expiry:%' BEGIN SELECT RAISE(ABORT, 'no finish for the test'); END;",
    );
    let clock_dir = tempfile::tempdir().unwrap();
    let swept = manager.zones().submit_record_expiry(
        &zone(),
        &clock_in(clock_dir.path()),
        UnixSeconds::new(300),
    );
    on_the_ledger(dir.path(), "DROP TRIGGER release_test_no_finish;");
    let ExpiryOutcome::Removed { finished, .. } = swept else {
        panic!("the sweep removes the expired record: {swept:?}");
    };
    assert_eq!(finished, SweepFinished::Received);
}

/// A change of records whose settlement the ledger refuses, while the witness of its place still
/// writes, owes its result `applied` (`command::journal::hooks::submit::witness_fails` and the
/// crash after it). The next writer tries the result while the ledger still refuses, and the one
/// after it once the ledger takes it (`command::journal::hooks::owed`: `ledger_call`, `warned`,
/// `crashes_after`). With each fallback, the update that meets the refusing ledger is refused for
/// the owed result, the next update goes on, and the change is settled with its stored `200`.
/// Break: a fallback of `witness_fails` that gives an error leaves the place of the change out of
/// the ledger, a fallback of `ledger_call` that gives an error keeps the result owed, so the last
/// update is refused too, and one of `warned` or `crashes_after` that panics fails the update.
#[test]
fn a_change_whose_settlement_the_ledger_refuses_is_owed_and_tried_through_the_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _live) = serving(dir.path());
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(150))
        .unwrap();
    on_the_ledger(
        dir.path(),
        "CREATE TRIGGER release_test_no_settle BEFORE UPDATE ON record_changes \
         BEGIN SELECT RAISE(ABORT, 'no settlement for the test'); END;",
    );
    let before = highest_witnessed(dir.path());
    let sent = add_record("k1", "r1");
    let answered =
        manager
            .zones()
            .submit_record_change(&sent, &|| UnixSeconds::new(200), &|| true, &|| {
                UnixSeconds::new(200)
            });
    assert!(
        !matches!(
            answered,
            RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(_))
        ),
        "the ledger took no settlement: {answered:?}"
    );
    assert!(
        highest_witnessed(dir.path()) > before,
        "the ledger holds the place of the change as a witness"
    );
    let refused = manager
        .zones()
        .submit_update(add_host("u2", b"b"), UnixSeconds::new(300));
    assert!(refused.is_err(), "the zone owes a result: {refused:?}");
    on_the_ledger(dir.path(), "DROP TRIGGER release_test_no_settle;");
    manager
        .zones()
        .submit_update(add_host("u3", b"c"), UnixSeconds::new(400))
        .unwrap();
    assert!(stored(&manager, &sent, 500), "the try settled the change");
}
