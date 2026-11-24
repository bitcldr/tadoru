mod aging;
mod aging_chains;
mod apex_ns;
mod cut_frames;
mod expiry_key;
mod notes_chains;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod outline;
mod stub_patch;
mod stub_property;
mod stub_rollback;

use super::super::checkpoint::{
    CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS,
};
use super::super::{CutDecision, Gone, JournalCommandError, RemakeDecision};
use super::*;
use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
use crate::live::Live;
use dns_proto::Update;
use tadoru_core::{ChangeOrigin, Transport};
use zone::journal::Kind;

/// An update to `example.test` that adds `new.example.test A 192.0.2.9`.
pub(in crate::command) fn add_host() -> Update<'static> {
    update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9], b"\x03new")
}

/// An update to `example.test` with one record of class IN at `owner`, then the rest of the
/// record from the type on.
pub(in crate::command) fn update(rest: &[u8], owner: &[u8]) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(rest);
    Update::parse(&bytes).unwrap().into_owned()
}

/// The line of [`ZONE_META`] that lets every address ask the zone.
const EVERY_ADDRESS: &str = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n";

/// `server` as `server.toml`, and [`ZONE_META`] with no `query_from` of its own, so the list of
/// `[zones]` that `server` writes decides for the zone.
fn narrowed_table(server: &str) -> Payload {
    Payload::Batch(vec![
        super::super::tests::replace("server.toml", server),
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            &ZONE_META.replacen(EVERY_ADDRESS, "", 1),
        ),
    ])
}

/// The `zone.toml` of a zone at `apex`, whose policy lets [`sender`] change every type at every
/// name of the zone. It answers every address, so that sender is inside its `query_from`.
fn meta(apex: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
         names = [\"{apex}\", \"*.{apex}\"]\ntypes = [\"*\"]\n"
    )
}

/// A sender that no rule of a test zone names.
pub(in crate::command) fn stranger() -> std::net::IpAddr {
    std::net::IpAddr::from([198, 51, 100, 1])
}

/// `command` as sent by `address` over `over`.
pub(in crate::command) fn sent_by(
    mut command: Command,
    address: std::net::IpAddr,
    over: Transport,
) -> Command {
    if let Payload::ZoneUpdate {
        sender, transport, ..
    } = &mut command.payload
    {
        *sender = address;
        *transport = over;
    }
    command
}

/// The sender of every update of these tests, which the policy of each test zone names.
fn sender() -> std::net::IpAddr {
    std::net::IpAddr::from([192, 0, 2, 1])
}

pub(in crate::command) fn command(name: &str, update: Update<'static>) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate {
            zone: "example-test".into(),
        },
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("example-test").unwrap(),
            update,
            sender: sender(),
            transport: Transport::Tcp,
        },
    }
}

/// No update policy reads a change of records through the API, as none reads the record of an
/// ACME challenge: the route is its authorization, so `remake_missing` and `held_replays` run
/// for it. A payload that is no change of records is refused by the check
/// of the policy, as before.
#[test]
fn no_policy_reads_a_record_change() {
    use crate::command::record_change::{CallerId, IdempotencyKey, QuotaScope, RecordSubmission};
    let (_dir, manager, live) = serving();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap();
    let lists = zone::Lists {
        add: vec![zone::Sent {
            item: zone::Add {
                item: zone::Item::new(
                    dns_proto::Name::from_text("h.example.test.").unwrap(),
                    dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                ),
                lifetime: None,
            },
            text: String::from("h.example.test. IN A 192.0.2.9"),
        }],
        ..zone::Lists::default()
    };
    let submission = RecordSubmission::new(
        zone.id().clone(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new("k").unwrap(),
        lists,
        None,
        String::from("operator"),
        QuotaScope::Shared,
    )
    .unwrap();
    let applying = manager.hold_applying().unwrap();
    let of = |name: &str, payload: Payload| Command {
        id: id(name),
        origin: tadoru_core::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        revision: None,
        payload,
    };
    let change = of(
        "records-1",
        Payload::RecordChange(submission.change().clone()),
    );
    assert!(!refused_by_policy(&applying, zone, &change, &[]));
    let other = of("adopt-1", Payload::Adopt);
    assert!(refused_by_policy(&applying, zone, &other, &[]));
}

/// A manager that serves `example.test`, with its live pointer.
pub(in crate::command) fn serving() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    serving_with(|manager| manager)
}

/// [`serving`], with `hooks` given the manager before the zone is made.
pub(in crate::command) fn serving_with(
    hooks: impl FnOnce(ConfigManager) -> ConfigManager,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = hooks(manager.with_live(Arc::clone(&live)));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    manager
        .submit(
            Command {
                id: id("add-zone"),
                origin: ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::Batch(vec![
                    files("zone.toml", ZONE_META),
                    files("records.zone", ZONE_RECORDS),
                ]),
            },
            100,
        )
        .unwrap();
    (dir, manager, live)
}

fn holds_new(live: &Live) -> bool {
    let name = dns_proto::Name::from_text("new.example.test").unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// A zone turned off stays in the live set, turned off, with its journal. The health report
/// names it `Off`, and an update that reaches the applier all the same is REFUSED, as the
/// update of a name outside every zone, and writes no transaction and no row. Turned on again,
/// it takes updates on the journal it had.
#[test]
fn a_zone_turned_off_is_held_named_and_takes_no_update() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    let meta = |text: String| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: text,
    };
    generation(
        &manager,
        "off",
        meta(format!("enabled = false\n{ZONE_META}")),
        300,
    );
    let snapshot = live.snapshot();
    let held = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the zone stays in the set");
    assert!(!held.enabled());
    assert!(holds_new(&live), "with the update of its journal");
    let states = manager.zone_states(&snapshot);
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::Off);
    let refused = manager
        .submit_update(command("u2", add("other", 7)), 400)
        .expect_err("a zone turned off");
    assert!(
        matches!(
            refused,
            UpdateFailed::Refused {
                rcode: Rcode::REFUSED,
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(
        manager.control.get(&id("u2")).unwrap().is_none(),
        "no row for it"
    );
    assert_eq!(transactions(&dir).len(), 1, "no transaction for it");

    generation(&manager, "on", meta(ZONE_META.to_string()), 500);
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    let done = manager
        .submit_update(command("u3", add("other", 7)), 600)
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    assert_eq!(transactions(&dir).len(), 2, "on the journal it had");
}

/// An update of a zone that the set does not hold is answered as the query path answers it: NOTAUTH
/// to a sender that a rule of the zone above its zone section names, and REFUSED to a stranger.
/// A sender that the rule names and `query_from` leaves out is a stranger too.
#[test]
fn an_update_of_a_zone_not_held_is_answered_as_the_query_path_answers() {
    let (_dir, manager, _live) = serving();
    let nowhere = |name: &str, from: std::net::IpAddr| {
        let command = Command {
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("nothing-here").unwrap(),
                update: add_host(),
                sender: from,
                transport: Transport::Tcp,
            },
            ..command(name, add_host())
        };
        manager
            .submit_update(command, 200)
            .expect_err("no such zone")
            .rcode()
    };
    assert_eq!(nowhere("n1", sender()), Rcode::NOTAUTH);
    assert_eq!(nowhere("n2", stranger()), Rcode::REFUSED);
    generation(
        &manager,
        "narrow",
        narrowed_table("[zones]\nquery_from = [\"198.51.100.0/24\"]\n"),
        300,
    );
    assert_eq!(
        nowhere("n3", sender()),
        Rcode::REFUSED,
        "outside query_from"
    );
}

/// An update that applied and is sent again after its zone was turned off gets the answer of
/// its row, and writes nothing new. A new update of that zone is refused.
#[test]
fn an_update_sent_again_to_a_zone_turned_off_gets_its_answer() {
    let (dir, manager, _live) = serving();
    let first = command("u1", add_host());
    let done = manager.submit_update(first.clone(), 200).unwrap();
    assert_eq!(done, UpdateDone::Applied);
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("enabled = false\n{ZONE_META}"),
        },
        300,
    );
    let row = manager.control.get(&id("u1")).unwrap();
    let again = manager.submit_update(first, 400).expect("its first answer");
    assert_eq!(again, UpdateDone::Repeated);
    assert_eq!(transactions(&dir).len(), 1, "no new transaction");
    assert_eq!(
        manager.control.get(&id("u1")).unwrap(),
        row,
        "the row as it was"
    );
    let refused = manager
        .submit_update(command("u2", add("other", 7)), 500)
        .expect_err("a new update of a zone turned off");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
}

/// An update of a zone turned off whose journal is missing under an anchor makes no journal
/// again and writes no row: the refusal comes before the remake. Review found the remake first.
#[test]
fn a_zone_turned_off_makes_no_journal_again() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("enabled = false\n{ZONE_META}"),
        },
        300,
    );
    std::fs::remove_file(journal(&dir)).unwrap();
    let refused = manager
        .submit_update(command("u2", add("other", 7)), 400)
        .expect_err("a zone turned off");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(!journal(&dir).exists(), "no journal was made again");
    assert!(
        manager.control.get(&id("u2")).unwrap().is_none(),
        "no row for it"
    );
}

/// An update appends one transaction, publishes the zone, makes no revision, and records its
/// place in the ledger.
#[test]
fn an_update_is_journaled_published_and_makes_no_revision() {
    let (dir, manager, live) = serving();
    assert!(!holds_new(&live));
    let done = manager
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    assert!(holds_new(&live), "the live pointer holds the new record");

    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    assert_eq!(reading.transactions.len(), 1);
    let (transaction, _) = &reading.transactions[0];
    assert_eq!((transaction.kind, transaction.sequence), (Kind::Change, 1));
    assert_eq!(transaction.added.len(), 2, "the record, and the new SOA");
    assert_eq!(transaction.serial_after, transaction.serial_before.plus(1));

    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "no new generation"
    );
    assert_eq!(live.revision(), 1, "and no new revision");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!((row.revision, row.state), (None, CommandState::Activated));
    let places = manager.control.places_of(&id("u1")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].sequence, 1);
    assert_eq!(
        manager.control.highest_sequence(places[0].journal).unwrap(),
        Some(1)
    );
    // The ledger names the zone of the command and of the journal it made, with the header
    // base, and records the journal in place.
    assert_eq!(
        manager.control.zones_of(&id("u1")).unwrap(),
        ["example-test"]
    );
    let row = manager.control.journal(places[0].journal).unwrap().unwrap();
    assert_eq!(
        (
            row.zone.as_deref(),
            row.base,
            row.base_checksum,
            row.in_place
        ),
        (Some("example-test"), 0, [0; 32], true)
    );
}

/// The same update twice: the second changes nothing and writes nothing. A repeated command
/// gets its first answer.
#[test]
fn a_repeat_and_an_update_that_changes_nothing_write_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    assert_eq!(
        manager
            .submit_update(command("u1", add_host()), 210)
            .unwrap(),
        UpdateDone::Repeated
    );
    assert_eq!(
        manager
            .submit_update(command("u2", add_host()), 220)
            .unwrap(),
        UpdateDone::Unchanged
    );
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    assert_eq!(reading.transactions.len(), 1);
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert!(manager.control.places_of(&id("u2")).unwrap().is_empty());
}

/// A refusal is recorded as failed, with its code for the client and its reason for the log,
/// and writes nothing. A prerequisite that fails is NXRRSET, and a zone this server does not
/// hold is NOTAUTH.
#[test]
fn a_refused_update_is_recorded_and_writes_nothing() {
    let (dir, manager, live) = serving();
    // The prerequisite "new.example.test has an A record" fails.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(
        b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
    );
    let failing = Update::parse(&bytes).unwrap().into_owned();
    let error = manager
        .submit_update(command("u1", failing.clone()), 200)
        .expect_err("the prerequisite fails");
    assert_eq!(error.rcode(), Rcode::NXRRSET, "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.is_some());
    // A retry of a refused command gets the same code back.
    let again = manager
        .submit_update(command("u1", failing), 210)
        .expect_err("refused before");
    assert_eq!(again.rcode(), Rcode::NXRRSET, "{again}");
    // The same identifier with another update is another change, and is refused.
    let other = manager
        .submit_update(command("u1", add_host()), 215)
        .expect_err("another change under one identifier");
    assert!(matches!(other, UpdateFailed::Failed { .. }), "{other}");

    let other = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("nothing-here").unwrap(),
            update: add_host(),
            sender: sender(),
            transport: Transport::Tcp,
        },
        ..command("u2", add_host())
    };
    let error = manager.submit_update(other, 220).expect_err("no such zone");
    assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
    assert!(!holds_new(&live));
    let zones = dir.path().join("state").join(crate::zones::DIR);
    assert!(
        !zones.join("example-test").join(FILE).exists(),
        "no journal was made"
    );
}

/// An identifier of a change of the configuration is refused for an update, and an update
/// with no live pointer is refused.
#[test]
fn an_update_needs_its_own_identifier_and_a_published_zone() {
    let (_dir, manager, _live) = serving();
    let error = manager
        .submit_update(command("add-zone", add_host()), 200)
        .expect_err("the identifier names a revision");
    assert!(matches!(
        error,
        UpdateFailed::Command(super::super::CommandError::NotARevision { .. })
    ));

    let (_dir, bare) = crate::command::tests::manager();
    let error = bare
        .submit_update(command("u1", add_host()), 200)
        .expect_err("nothing is published");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
}

/// A zone whose generation marks a journal that is missing is a lost journal. The update
/// refuses rather than start the journal over at zero.
#[test]
fn a_lost_journal_is_not_started_over() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    // A generation after the first update marks the journal.
    manager
        .submit(
            super::super::tests::command(
                "note",
                Payload::CreateFile {
                    path: std::path::PathBuf::from("notes/a.md"),
                    content: "x\n".into(),
                },
            ),
            300,
        )
        .unwrap();
    let journal = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test")
        .join(FILE);
    std::fs::remove_file(&journal).unwrap();
    let error = manager
        .submit_update(
            command(
                "u2",
                update(
                    &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 10],
                    b"\x04more",
                ),
            ),
            400,
        )
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal.exists());
}

pub(in crate::command) fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test")
        .join(FILE)
}

fn transactions(dir: &tempfile::TempDir) -> Vec<(u64, u32, u32)> {
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    reading
        .transactions
        .iter()
        .map(|(transaction, _)| {
            (
                transaction.sequence,
                transaction.serial_before.value(),
                transaction.serial_after.value(),
            )
        })
        .collect()
}

/// The update that adds `<label>.example.test A 192.0.2.<last>`.
pub(in crate::command) fn add(label: &str, last: u8) -> Update<'static> {
    let mut owner = vec![u8::try_from(label.len()).unwrap()];
    owner.extend_from_slice(label.as_bytes());
    update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last], &owner)
}

pub(in crate::command) fn generation(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) {
    manager
        .submit(super::super::tests::command(name, payload), now)
        .unwrap();
}

/// A generation checked against its files alone, as a build before the replay of the check
/// made one ([`FILES_ALONE`]).
pub(in crate::command) fn generation_of_files(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) {
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    generation(manager, name, payload, now);
}

pub(in crate::command) fn note() -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from("notes/a.md"),
        content: "x\n".into(),
    }
}

/// The ledger records a new journal after its file is written, so a write that fails
/// records nothing and makes nothing.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_journal_whose_write_fails_records_nothing() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    // The state root takes no new entry, so `zones/` cannot be made. Reading finds no journal.
    // `Journal::create` sets the mode of a directory that it finds, so a `zones/` that is
    // there would be opened up again.
    let _ = std::fs::remove_dir_all(&zones);
    let state = dir.path().join("state");
    let mode = |mode| std::os::unix::fs::PermissionsExt::from_mode(mode);
    std::fs::set_permissions(&state, mode(0o555)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::create_dir(&zones).is_ok() {
        std::fs::remove_dir(&zones).unwrap();
        std::fs::set_permissions(&state, mode(0o755)).unwrap();
        return;
    }
    let result = manager.submit_update(command("u1", add_host()), 200);
    std::fs::set_permissions(&state, mode(0o755)).unwrap();
    let error = result.expect_err("the journal cannot be made");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");

    let rows: Vec<([u8; 16], Option<String>, bool)> = {
        let connection = manager.control.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT journal, zone, in_place FROM journals")
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                    row.get(1)?,
                    row.get(2)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(rows.is_empty(), "{rows:?}");
    assert!(!zones.exists(), "nothing was made");
}

/// A journal that the ledger cannot record in place takes no append. Its file stays in place,
/// and the next update records it in place and appends to it, after a restart or not.
#[cfg(debug_assertions)]
#[test]
fn a_journal_not_recorded_in_place_is_recorded_before_its_append() {
    let (dir, manager, _live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_place BEFORE UPDATE ON journals
             BEGIN SELECT RAISE(ABORT, 'no place'); END;",
        )
        .unwrap();
    let error = manager
        .submit_update(command("u1", add_host()), 200)
        .expect_err("the journal is not recorded in place");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(journal(&dir).exists(), "the file stays in place");
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert!(
        !manager
            .control
            .journal(header.id.octets())
            .unwrap()
            .unwrap()
            .in_place
    );
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_place")
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    manager
        .submit_update(command("u2", add("a", 1)), 210)
        .unwrap();
    let places = manager.control.places_of(&id("u2")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].journal, header.id.octets());
    let row = manager.control.journal(places[0].journal).unwrap().unwrap();
    assert!(row.in_place, "the journal that took the append is in place");
}

/// A crash after each step of the order of a new journal leaves what the next writer finishes,
/// with a restart before it or not. After step 1 the ledger does not record the journal in
/// `updates.jnl.new`, so it moves to `updates.jnl.replaced`, and the update makes a journal of
/// its own. After step 2 the update finishes the journal and appends to it, and after step 4 it
/// records the journal in place and appends to it. A new journal that is not the current one,
/// beside a journal in place, moves aside too.
#[test]
fn a_crash_after_each_step_of_a_new_journal_is_finished() {
    for (step, restart) in [
        (1, false),
        (2, false),
        (4, false),
        (1, true),
        (2, true),
        (4, true),
    ] {
        let (dir, manager, live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let revision = manager.generations.current().unwrap().unwrap();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header).unwrap();
        if step >= 2 {
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
        }
        if step >= 4 {
            drop(Journal::place(&zones, &example_test()).unwrap());
        }
        let (manager, _live) = if restart {
            drop(manager);
            let (manager, live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "{step}: {:?}",
                replayed.stopped
            );
            (manager, live)
        } else {
            (manager, live)
        };
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let place = manager.control.places_of(&id("u1")).unwrap()[0];
        let directory = zones.join("example-test");
        assert!(!directory.join(format!("{FILE}.new")).exists(), "{step}");
        if step == 1 {
            assert_ne!(place.journal, header.id.octets(), "{step}");
            assert!(
                directory.join(format!("{FILE}.replaced")).exists(),
                "{step}"
            );
        } else {
            assert_eq!(place.journal, header.id.octets(), "{step}");
        }
        let row = manager.control.journal(place.journal).unwrap().unwrap();
        assert!(row.in_place, "{step}");
    }

    // A new journal that the ledger does not hold, beside a journal in place.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let stray = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &stray).unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    assert_eq!(
        manager.control.places_of(&id("u2")).unwrap()[0].journal,
        first
    );
    let directory = zones.join("example-test");
    assert!(!directory.join(format!("{FILE}.new")).exists());
    assert!(directory.join(format!("{FILE}.replaced")).exists());
}

/// A journal in place of a zone with no anchor, which the ledger records out of place, is
/// recorded in place by `bound` before the update appends to it. The journal was made under
/// revision 99, which does not run, so `bound` reads no chain. An update that `bound` refuses,
/// because the zone served lacks a transaction of the journal, records nothing in place. Nor
/// does a row of another zone with the id of the journal in the file.
#[test]
fn a_journal_of_a_zone_with_no_anchor_is_recorded_in_place_before_its_append() {
    for case in ["appended", "refused", "another zone"] {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let zone = if case == "another zone" {
            "other-zone"
        } else {
            "example-test"
        };
        manager
            .control
            .record_journal(header.id.octets(), zone, 0, [0; 32], 99)
            .unwrap();
        let mut made = Journal::create(&zones, &header).unwrap();
        if case == "refused" {
            made.append(&Transaction {
                kind: Kind::Change,
                sequence: 1,
                serial_before: Serial::new(1),
                serial_after: Serial::new(2),
                time: 1,
                command: command_digest(&id("u0")),
                removed: Vec::new(),
                added: Vec::new(),
                noted: Vec::new(),
            })
            .unwrap();
        }
        drop(made);
        let result = manager.submit_update(command("u1", add("a", 1)), 200);
        let row = manager
            .control
            .journal(header.id.octets())
            .unwrap()
            .unwrap();
        match case {
            "appended" => {
                result.unwrap();
                let place = manager.control.places_of(&id("u1")).unwrap()[0];
                assert_eq!(place.journal, header.id.octets());
                assert!(row.in_place, "{case}");
            }
            "refused" => {
                let error = result.expect_err("the zone served lacks a transaction");
                assert!(error.to_string().contains("does not hold"), "{error}");
                assert!(!row.in_place, "{case}");
            }
            _ => assert!(!row.in_place, "{case}"),
        }
    }
}

/// A new journal left past step 2 under an earlier revision is no current journal after a
/// generation, because it has no anchor under the revision that runs. The update
/// moves it aside and makes a journal of its own, which the next generation marks.
#[test]
fn a_new_journal_of_an_earlier_revision_is_moved_aside() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let revision = manager.generations.current().unwrap().unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    generation(&manager, "n1", note_at("one"), 150);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let place = manager.control.places_of(&id("u1")).unwrap()[0];
    assert_ne!(place.journal, header.id.octets());
    let directory = zones.join("example-test");
    assert!(directory.join(format!("{FILE}.replaced")).exists());
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager).head.journal, place.journal);
}

/// The finish of a new journal over a journal in place. A remake that the ledger
/// records as the current journal moves the old file to `updates.jnl.replaced`, and itself into
/// place. A new journal with the id of the journal in place, which the ledger records in place,
/// is not out of place, so it moves aside, and the journal in place keeps its frames. So does a
/// journal that the ledger records with no link, beside the journal in place, marked or not: it
/// is not on the chain, which reads `updates.jnl` as the file. A new journal that cannot be read
/// fails the update.
#[test]
fn the_finish_of_a_new_journal_over_a_journal_in_place() {
    for case in [
        "remake",
        "the same journal",
        "no link",
        "no link, not marked",
        "unreadable",
    ] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let manager = if case == "no link" {
            generation(&manager, "n1", note_at("one"), 250);
            drop(manager);
            restarted(&dir).0
        } else {
            manager
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let directory = zones.join("example-test");
        let revision = manager.generations.current().unwrap().unwrap();
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        match case {
            "remake" => {
                let remake = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
                };
                manager
                    .control
                    .record_replacement(
                        remake.id.octets(),
                        "example-test",
                        0,
                        [0; 32],
                        revision,
                        state::Replacement::Remake {
                            from: Some(first.octets()),
                        },
                        state::FreezeRead::Unread,
                    )
                    .unwrap();
                Journal::write_new(&zones, &remake).unwrap();
                // The update can be refused after the finish; the files are what count here.
                let _ = manager.submit_update(command("u2", add("b", 2)), 300);
                let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                assert_eq!(placed.header.id, remake.id, "{case}");
                let row = manager
                    .control
                    .journal(remake.id.octets())
                    .unwrap()
                    .unwrap();
                assert!(row.in_place, "{case}");
                let replaced = directory.join(format!("{FILE}.replaced"));
                let (old, _) = Header::read(&std::fs::read(replaced).unwrap()).unwrap();
                assert_eq!(old.id, first, "{case}");
            }
            "the same journal" => {
                Journal::write_new(&zones, &reading.header).unwrap();
                manager
                    .submit_update(command("u2", add("b", 2)), 300)
                    .unwrap();
                assert_eq!(transactions(&dir).len(), 2, "{case}");
                assert!(
                    directory.join(format!("{FILE}.replaced")).exists(),
                    "{case}"
                );
            }
            "no link" | "no link, not marked" => {
                let stray = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let running = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_journal(stray.id.octets(), "example-test", 0, [0; 32], running)
                    .unwrap();
                Journal::write_new(&zones, &stray).unwrap();
                manager
                    .submit_update(command("u2", add("b", 2)), 300)
                    .unwrap();
                assert_eq!(transactions(&dir).len(), 2, "{case}");
                let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                assert_eq!(placed.header.id, first, "{case}");
                assert!(
                    directory.join(format!("{FILE}.replaced")).exists(),
                    "{case}"
                );
            }
            _ => {
                std::fs::create_dir(directory.join(format!("{FILE}.new"))).unwrap();
                let error = manager
                    .submit_update(command("u2", add("b", 2)), 300)
                    .expect_err("the new journal cannot be read");
                assert!(error.to_string().contains("cannot be read"), "{error}");
            }
        }
    }
}

/// A link to nothing in place of the journal of a zone with no journal refuses the update
/// before anything is written: no new journal and no row.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_first_journal_writes_nothing() {
    let (dir, manager, _live) = serving();
    let directory = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test");
    std::fs::create_dir_all(&directory).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), directory.join(FILE)).unwrap();
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("a link to nothing holds no journal");
    assert!(error.to_string().contains("holds no journal"), "{error}");
    assert!(!directory.join(format!("{FILE}.new")).exists());
    let rows: i64 = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// A torn create, a new journal cut short before the ledger recorded it, is met by a
/// generation, then a start, then an update. The generation records nothing for the zone, the
/// start serves its files, and the update moves the torn file aside and makes a journal of its
/// own.
#[test]
fn a_torn_create_is_moved_aside_by_the_next_update() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    let new = zones.join("example-test").join(format!("{FILE}.new"));
    let bytes = std::fs::read(&new).unwrap();
    std::fs::write(&new, &bytes[..10]).unwrap();
    generation(&manager, "n1", note_at("one"), 150);
    let (journals, unmarked) = running_record(&manager);
    assert!(
        journals.is_empty() && unmarked.is_empty(),
        "{journals:?} {unmarked:?}"
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let place = manager.control.places_of(&id("u1")).unwrap()[0];
    assert_ne!(place.journal, header.id.octets());
    assert!(!new.exists());
    assert!(
        zones
            .join("example-test")
            .join(format!("{FILE}.replaced"))
            .exists()
    );
}

/// Two changes in a row: the second appends after the first, from the serial it left.
#[test]
fn two_updates_in_a_row_follow_each_other() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
}

/// A journal cut back to a whole frame, below what this process appended or what the ledger
/// holds, is refused as lost, and nothing is appended or published.
#[test]
fn a_journal_short_of_what_is_known_is_refused() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let after_one = std::fs::read(journal(&dir)).unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    std::fs::write(journal(&dir), &after_one).unwrap();
    for restarted in [false, true] {
        if restarted {
            // The heads of this process are gone after a restart, and the ledger still knows.
            manager.heads.lock().unwrap().clear();
        }
        let name = format!("u3-{restarted}");
        let error = manager
            .submit_update(command(&name, add("c", 3)), 220)
            .expect_err("the journal ends short");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert_eq!(transactions(&dir).len(), 1);
        let row = manager.control.get(&id(&name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }
    let c = dns_proto::Name::from_text("c.example.test").unwrap();
    assert!(
        !live
            .load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == c))
    );
}

/// After a restart, a journal cut back to its header holds no transaction whose serial the
/// update could compare, and the ledger still knows its highest sequence. It is refused as
/// lost.
#[test]
fn a_journal_cut_to_its_header_is_refused_by_the_ledger() {
    let (dir, manager, _live) = serving();
    let header_only = {
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (_, length) = Header::read(&bytes).unwrap();
        bytes[..length].to_vec()
    };
    std::fs::write(journal(&dir), &header_only).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("the ledger knows sequence 1");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(transactions(&dir).is_empty());
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A journal replaced by another one, with no transaction to compare, is refused: by the head
/// this process wrote where no generation marks the journal yet, and after a restart by the
/// marks of the running generation.
#[test]
fn a_replaced_journal_is_refused() {
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        if marked {
            generation(&manager, "note", note(), 250);
            manager.heads.lock().unwrap().clear();
        }
        let other = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        other.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another journal");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{marked}: {error}");
        assert!(transactions(&dir).is_empty(), "{marked}");
    }
}

/// A journal lost right after the first update, before any generation marks it, is not
/// started over at zero.
#[test]
fn a_journal_lost_before_any_generation_is_not_started_over() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal(&dir).exists());
}

/// A generation after an update serves the zone with its journal replayed, and the zone takes
/// the next update. After a generation checked against its files alone, the zone served lacks
/// the journal. The next update is then refused rather than journaled against the older zone.
#[test]
fn an_update_after_a_generation_follows_the_journal() {
    for files_alone in [false, true] {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        if files_alone {
            generation_of_files(&manager, "note", note(), 300);
            let error = manager
                .submit_update(command("u2", add("b", 2)), 400)
                .expect_err("the zone does not hold the journal");
            assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
            assert_eq!(transactions(&dir), [(1, 1, 2)]);
            continue;
        }
        generation(&manager, "note", note(), 300);
        assert!(serves(&live, "a"), "the replayed zone");
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        manager
            .submit_update(command("u2", add("b", 2)), 400)
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
    }
}

/// The check of a generation replays the journal and writes nothing, and a zone that the
/// change does not touch refuses nothing. A damaged journal stops its zone, as the start does,
/// and the file stays as it is. A torn tail stays, and the zone is served replayed. A header
/// cut short stays too. The next start cuts the tail and moves the header aside.
#[test]
fn the_check_of_a_generation_writes_nothing_and_stops_what_the_start_stops() {
    for case in ["damaged", "torn", "header"] {
        let (dir, manager, live) = serving();
        if case == "header" {
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::write(journal(&dir), b"TAD").unwrap();
        } else {
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .submit_update(command(name, add(label, last)), 200)
                    .unwrap();
            }
        }
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        match case {
            "damaged" => *bytes.last_mut().unwrap() ^= 1,
            "torn" => bytes.extend_from_slice(&[0, 0, 1]),
            _ => {}
        }
        std::fs::write(journal(&dir), &bytes).unwrap();
        generation(&manager, "note", note(), 300);
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes, "{case}");
        match case {
            "damaged" => {
                let reason = stop_of(&live).flatten().expect("stopped");
                assert!(reason.contains("damaged"), "{reason}");
                let states = manager.zone_states(&live.snapshot());
                assert_eq!(states[0].1, ZoneState::Stopped, "{states:?}");
            }
            "torn" => assert!(serves(&live, "b"), "{case}"),
            _ => assert_eq!(stop_of(&live), Some(None), "{case}"),
        }
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        match case {
            "damaged" => assert_eq!(replayed.stopped.len(), 1, "{case}"),
            _ => assert_eq!(replayed.cut, [example_test()], "{case}"),
        }
    }
}

/// A replayed set that breaks a rule of a set of zones refuses the generation. An update of
/// `other.test` makes `host` an alias. A generation then adds an MX of `example.test` at that
/// name, which the files of `other.test` do not hold as an alias.
#[test]
fn a_replayed_set_that_breaks_a_rule_of_zones_refuses_the_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    manager
        .submit_update(
            command_other("o1", update_in(OTHER, &alias, b"\x04host")),
            200,
        )
        .unwrap();
    let records = format!("{ZONE_RECORDS}@ IN MX 10 host.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    let error = manager
        .submit(super::super::tests::command("mx", edit), 300)
        .expect_err("the MX names an alias of the replayed zone");
    assert!(error.to_string().contains("set of zones"), "{error}");
}

/// The check of a generation keeps a head `Unsettled`, as the start does.
#[test]
fn a_generation_keeps_an_unsettled_head() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the update set a head");
    };
    let unsettled = Head::Unsettled { known: place };
    manager.set_head(&example_test(), unsettled);
    generation(&manager, "note", note(), 300);
    assert_eq!(manager.head(&example_test()), Some(unsettled));
}

/// A reading that says nothing of the journal refuses the generation, whether the generation
/// changes the zone or not. The zone keeps serving as it was. The ledger cannot give the
/// highest sequences in two cases. In the others, the start cannot open the journal for its
/// appends, or cannot open the directory of the zone to sync it.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_cannot_be_read_refuses_the_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for case in ["ledger", "ledger, changed", "read-only", "directory"] {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        if case == "read-only" {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o444);
                std::fs::set_permissions(journal(&dir), mode).unwrap();
            }
            // A user that the mode does not stop, such as root, cannot run this case.
            let opens = std::fs::OpenOptions::new().write(true).open(journal(&dir));
            if opens.is_ok() {
                continue;
            }
        } else if case == "directory" {
            // The directory of the zone can be passed through and not read, so the start
            // cannot sync it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o311);
                std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
            }
            if std::fs::File::open(journal(&dir).parent().unwrap()).is_ok() {
                continue;
            }
        } else {
            manager
                .control
                .lock_for_tests()
                .execute_batch("DROP TABLE journal_highest")
                .unwrap();
        }
        let payload = match case {
            "ledger, changed" => {
                let records = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
                super::super::tests::replace("zones/example-test/records.zone", &records)
            }
            _ => note(),
        };
        let error = manager
            .submit(super::super::tests::command("change", payload), 300)
            .expect_err("nothing says whether the journal replays");
        // Before the asserts, so a failed assert leaves a directory that can be removed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
        }
        let error = error.to_string();
        assert!(error.contains("can be submitted again"), "{case}: {error}");
        if case == "directory" {
            let directory = journal(&dir).parent().unwrap().display().to_string();
            assert!(error.contains("open the directory"), "{case}: {error}");
            assert!(error.contains(&directory), "{case}: {error}");
        }
        assert!(serves(&live, "a") && stop_of(&live) == Some(None), "{case}");
    }
}

/// A header cut short of a remake that the ledger records out of place stays as it is after a
/// generation. The next start moves it aside, as it does today.
#[test]
fn a_generation_leaves_a_header_cut_short_of_an_anchored_zone() {
    let (dir, _remake, ledger) = remade(false, |zones, _, _| {
        std::fs::write(zones.join("example-test").join(FILE), b"TAD").unwrap();
    });
    drop(ledger);
    generation(&stopped(&dir), "after-the-remake", note_at("after"), 300);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TAD");
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert!(!journal(&dir).exists());
}

/// A rollback and a restore list a zone whose current journal under the parent is lost,
/// though the parent neither marks nor lists it. The journal was made under the
/// parent and is missing, and the ledger knows sequence 1 of it. A missing journal that took
/// no update is not lost, and the generation records nothing for its zone, unless a command
/// that names the zone waits. A file that holds another empty journal of the zone is lost, and
/// so is a header cut short in place while a command waits. A restore submits
/// `Payload::Adopt` over the generation that it put back.
#[test]
fn a_rollback_and_a_restore_list_a_zone_whose_journal_is_lost() {
    // What stands in place of the journal at the rollback.
    #[derive(Debug, Clone, Copy)]
    enum Left {
        Missing,
        AnotherEmptyJournal,
        HeaderCutShort,
    }
    // The put-back command, whether the journal took an update, what is left of it, whether a
    // command waits for the zone, and whether the generation lists the zone.
    let cases = [
        (
            Payload::Rollback { to: 1 },
            true,
            Left::Missing,
            false,
            true,
        ),
        (
            Payload::Rollback { to: 1 },
            false,
            Left::Missing,
            false,
            false,
        ),
        (
            Payload::Rollback { to: 1 },
            false,
            Left::Missing,
            true,
            true,
        ),
        (
            Payload::Rollback { to: 1 },
            true,
            Left::AnotherEmptyJournal,
            false,
            true,
        ),
        (
            Payload::Rollback { to: 1 },
            false,
            Left::HeaderCutShort,
            true,
            true,
        ),
        (Payload::Adopt, true, Left::Missing, false, true),
    ];
    for (put_back, updated, left, waits, lost) in cases {
        let (dir, manager, _live) = serving();
        generation(&manager, "n1", note_at("one"), 150);
        let revision = manager.generations.current().unwrap().unwrap();
        if updated {
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
        } else {
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let zones = dir.path().join("state").join(crate::zones::DIR);
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        let (journals, unmarked) = running_record(&manager);
        assert!(
            journals.is_empty() && unmarked.is_empty(),
            "{journals:?} {unmarked:?}"
        );
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        match left {
            Left::Missing => {}
            // An empty journal that the ledger does not know: the old rules mark an empty
            // journal at its base, so only the lost reading lists the zone.
            Left::AnotherEmptyJournal => {
                let (header, _) = Header::read(&bytes).unwrap();
                let other = Header {
                    id: new_id(),
                    ..header
                };
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &other).unwrap());
            }
            Left::HeaderCutShort => std::fs::write(journal(&dir), &bytes[..10]).unwrap(),
        }
        manager.heads.lock().unwrap().clear();
        if waits {
            // A command at `received` that names the zone can be in the journal in place.
            manager
                .control
                .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 290)
                .unwrap();
        }
        generation(&manager, "back", put_back.clone(), 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(journals.is_empty(), "{put_back:?} {left:?}: {journals:?}");
        if lost {
            assert_eq!(unmarked, ["example-test"], "{put_back:?} {left:?}");
        } else {
            assert!(unmarked.is_empty(), "{put_back:?} {left:?}: {unmarked:?}");
        }
    }
}

/// A rollback over a ledger that cannot give the chain lists a zone whose journal is missing
/// and whose directory is there, as a generation that follows the parent does.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_over_a_ledger_that_cannot_answer_lists_a_missing_journal() {
    let (dir, manager, _live) = serving();
    generation(&manager, "n1", note_at("one"), 150);
    let zones = dir.path().join("state").join(crate::zones::DIR);
    std::fs::create_dir_all(zones.join("example-test")).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
        .unwrap();
    // The marks alone: the replay refuses a generation over a ledger that fails.
    generation_of_files(&manager, "back", Payload::Rollback { to: 1 }, 300);
    let (journals, unmarked) = running_record(&manager);
    assert!(journals.is_empty(), "{journals:?}");
    assert_eq!(unmarked, ["example-test"]);
}

/// A zone that the running generation lists as unmarked, whose journal is gone, is a lost
/// journal too.
#[test]
fn a_missing_journal_of_an_unmarked_zone_is_lost() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    std::fs::remove_file(journal(&dir)).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 400)
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal(&dir).exists());
}

/// A write to the disk that fails leaves the row at `received` for the recovery by the command
/// id, and the zone takes no further update in this process. The next row says why. The switch
/// fails the write before it starts, so what this holds is the stop, not a frame left whole.
#[test]
fn a_zone_whose_append_did_not_settle_takes_no_update() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u0", add("z", 9)), 150)
        .unwrap();
    crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    assert_eq!(error.rcode(), Rcode::SERVFAIL);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received, "left for the recovery");
    let next = manager
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("unsettled");
    assert!(matches!(next, UpdateFailed::Failed { .. }), "{next}");
    assert_eq!(transactions(&dir).len(), 1, "nothing more was appended");
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A refusal of `append` that comes before anything is written is settled: the row says
/// `failed`, and the zone is not stopped. A sequence past what the ledger records, and one
/// past what a number holds, are both refused that way, and neither panics.
#[test]
fn a_refusal_of_the_journal_before_any_write_is_settled() {
    for base in [u64::try_from(i64::MAX).unwrap(), u64::MAX] {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        for name in ["u1", "u2"] {
            let error = manager
                .submit_update(command(name, add("a", 1)), 200)
                .expect_err("past the highest sequence");
            assert!(
                matches!(error, UpdateFailed::Failed { .. }),
                "{base}: {error}"
            );
            let row = manager.control.get(&id(name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed, "{base}");
        }
        assert!(transactions(&dir).is_empty());
    }
}

/// The applier records the revision served when it makes a journal. A journal made before a
/// generation that changed the records, missing when that generation was made and back since,
/// is listed by the next generation rather than marked onto the new records.
#[test]
fn a_journal_back_from_before_the_parent_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    let (dir, manager, _live) = serving();
    let served = manager.generations.current().unwrap().unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let path = journal(&dir);
    let (header, _) = Header::read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        Some(served)
    );

    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(
        &manager,
        "edit",
        super::super::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    std::fs::rename(&aside, &path).unwrap();
    generation(&manager, "note", note(), 400);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A journal that the applier did not make keeps no first revision: an append to it records
/// none, so the next generation lists its zone rather than marks it.
#[test]
fn an_append_to_a_journal_of_unknown_origin_records_no_first_revision() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let (on_disk, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        on_disk.id, header.id,
        "the update appended to the journal there"
    );
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        None
    );
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// The ordinary first marking, with no record by hand: the applier makes the journal and
/// records the revision served, and the next generation, which leaves the zone alone, marks the
/// journal from its base to its head.
#[test]
fn the_next_generation_marks_a_journal_the_applier_made() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    let marks = &record.journals[..];
    assert_eq!(marks.len(), 1);
    assert_eq!(
        (
            marks[0].zone.as_str(),
            marks[0].base.sequence,
            marks[0].head.sequence
        ),
        ("example-test", 0, 1)
    );
}

/// The applier records the revision served, not the one the pointer names. Where the commit of
/// a generation that changed the records did not return, the live snapshot still serves the
/// revision before it, a journal made then records that revision, and the next generation
/// lists the zone rather than marks the journal onto records that do not hold it.
#[test]
fn a_journal_made_after_a_publish_that_did_not_return_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let armed = Arc::new(AtomicBool::new(false));
    let manager = {
        let armed = Arc::clone(&armed);
        manager
            .with_live(Arc::clone(&live))
            .with_commit(Box::new(move |_: &crate::Snapshot| {
                if armed.swap(false, Ordering::SeqCst) {
                    panic!("a commit hook that fails once");
                }
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    armed.store(true, Ordering::SeqCst);
    let edited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            super::super::tests::command(
                "edit",
                super::super::tests::replace("zones/example-test/records.zone", &at_two),
            ),
            150,
        )
    }));
    assert!(edited.is_err());
    assert_eq!(live.revision(), 1);
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        Some(1),
        "the revision served"
    );
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// The revision of a checkpoint that was made.
fn made(checkpointed: Result<super::super::Checkpointed, crate::CommandError>) -> crate::Applied {
    match checkpointed {
        Ok(super::super::Checkpointed::Made(applied)) => applied,
        other => panic!("a checkpoint is made: {other:?}"),
    }
}

/// The marks of zone `example-test` in the generation of `revision`.
fn marks_at(
    manager: &ConfigManager,
    revision: u64,
) -> (Option<crate::generation::ZoneMarks>, bool) {
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .cloned();
    (
        marks,
        record.unmarked.iter().any(|zone| zone == "example-test"),
    )
}

/// A checkpoint writes the zone at the head into `records.zone`, and its generation records
/// the head as both marks. The next generation keeps that base, a start replays nothing and
/// serves the same records, and the next update appends after the head. The same checkpoint
/// again is answered as the first.
#[test]
fn a_checkpoint_moves_the_base_to_the_head() {
    let (dir, manager, live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    let (marks, listed) = marks_at(&manager, applied.revision);
    let marks = marks.expect("the checkpoint marks the zone");
    assert!(!listed);
    assert_eq!((marks.base, marks.base.sequence), (marks.head, 2));
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(
        text.contains("192.0.2.2") && text.contains("( 3 3600"),
        "{text}"
    );
    assert!(serves(&live, "a") && serves(&live, "b"));
    let revisions = manager.control.revisions(None, 10).unwrap().len();
    assert_eq!(
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 310)
            .unwrap(),
        super::super::Checkpointed::Already {
            revision: applied.revision
        }
    );
    assert_eq!(
        manager.control.revisions(None, 10).unwrap().len(),
        revisions
    );
    // The audit lists the checkpoint, which is a revision.
    let audit = manager.audit(0, 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.revision == Some(applied.revision)),
        "{audit:?}"
    );

    generation(&manager, "note", note(), 320);
    let running = manager.generations.current().unwrap().unwrap();
    assert_eq!(marks_at(&manager, running).0.unwrap().base, marks.head);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty() && replayed.stopped.is_empty());
    assert!(serves(&live, "a") && serves(&live, "b"));
    manager
        .submit_update(command("u3", add("c", 3)), 400)
        .unwrap();
    assert_eq!(transactions(&dir).last(), Some(&(3, 3, 4)));
    assert!(serves(&live, "c"));
}

/// The bound of the text of `example.test` as the live pointer serves it.
fn text_bound(live: &Live) -> u64 {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .text_bound()
}

/// An update that grows a zone past the room of one master file is REFUSED, is recorded, and
/// appends nothing. A removal in a zone over the room shrinks it and passes, and the room it
/// frees takes an add again.
#[test]
fn an_update_past_the_room_of_a_zone_file_is_refused() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("h1", 1)), 200)
        .unwrap();
    let room = text_bound(&live);
    manager.set_room_for_tests(room, u64::MAX);
    let refused = manager.submit_update(command("u2", add("h2", 2)), 210);
    let Err(UpdateFailed::Refused { rcode, reason }) = refused else {
        panic!("an update past the room is refused: {refused:?}");
    };
    assert_eq!(rcode, Rcode::REFUSED);
    assert!(reason.contains("one zone file holds"), "{reason}");
    assert_eq!(transactions(&dir).len(), 1, "nothing appended");
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);

    // A cap under the bound and at the export: the zone is past it by its bound alone.
    let export = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .export()
        .len();
    manager.set_room_for_tests(u64::try_from(export).unwrap(), u64::MAX);
    let removal = update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x02h1");
    manager.submit_update(command("u3", removal), 220).unwrap();
    assert!(!serves(&live, "h1"));
    let refused = manager.submit_update(command("u4", add("h3", 1)), 230);
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "{refused:?}"
    );
    manager.set_room_for_tests(room, u64::MAX);
    manager
        .submit_update(command("u5", add("h3", 1)), 240)
        .unwrap();
    assert!(serves(&live, "h3"));
}

/// The bound of a zone is counted record by record once, and then carried by each change,
/// which keeps it equal to the bound of the zone served. A new revision counts it once again.
#[test]
fn the_bound_of_a_zone_is_carried_from_update_to_update() {
    let (_dir, manager, live) = serving();
    let counts = || super::super::room::TEXT_COUNTS.with(std::cell::Cell::get);
    let start = counts();
    for (name, label) in [("u1", "h1"), ("u2", "h2"), ("u3", "h3")] {
        manager
            .submit_update(command(name, add(label, 1)), 200)
            .unwrap();
        assert_eq!(
            manager.kept_text_bound(&example_test()),
            Some(text_bound(&live))
        );
    }
    assert_eq!(counts() - start, 1, "counted once");
    // A revision that changes no file of the zone keeps the bound, and so does the checkpoint
    // of the zone, which keeps it under the files it writes.
    generation(&manager, "note", note(), 210);
    manager
        .submit_update(command("u4", add("h4", 1)), 220)
        .unwrap();
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 230));
    manager
        .submit_update(command("u5", add("h5", 1)), 240)
        .unwrap();
    assert_eq!(counts() - start, 1, "carried across both revisions");
    assert_eq!(
        manager.kept_text_bound(&example_test()),
        Some(text_bound(&live))
    );
}

/// A bound that drifted below the records that an update removes refuses the update and is
/// dropped, and the next update counts it again.
#[test]
fn a_bound_that_drifted_refuses_and_is_counted_again() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("h1", 1)), 200)
        .unwrap();
    manager.set_text_bound_for_tests(&example_test(), 1);
    let removal = || update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x02h1");
    let refused = manager.submit_update(command("u2", removal()), 210);
    let Err(UpdateFailed::Failed { reason }) = refused else {
        panic!("a drifted bound refuses: {refused:?}");
    };
    assert!(reason.contains("counted again"), "{reason}");
    assert_eq!(transactions(&dir).len(), 1, "nothing appended");
    assert_eq!(manager.kept_text_bound(&example_test()), None);
    manager
        .submit_update(command("u3", removal()), 220)
        .unwrap();
    assert_eq!(
        manager.kept_text_bound(&example_test()),
        Some(text_bound(&live))
    );
}

/// A zone past the cap of one master file takes no change whose export grows, though its bound
/// falls: the delete of a name of many short records and the add of one long TXT record.
#[test]
fn a_zone_past_the_file_cap_takes_no_change_that_grows_its_text() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let many: String = (1..=10)
        .map(|last| format!("big IN A 192.0.2.{last}\n"))
        .collect();
    generation(
        &manager,
        "many",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{many}"),
        },
        150,
    );
    manager.set_room_for_tests(1, u64::MAX);
    // The delete of the name `big`, then an add of a TXT record of 600 octets at `t`.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 2, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(b"\x03big\x07example\x04test\x00\x00\xff\x00\xff\0\0\0\0\0\0");
    bytes.extend_from_slice(b"\x01t\x07example\x04test\x00\x00\x10\x00\x01\0\0\x01\x2c");
    bytes.extend_from_slice(&603u16.to_be_bytes());
    for _ in 0..3 {
        bytes.push(200);
        bytes.extend_from_slice(&[b'x'; 200]);
    }
    let update = Update::parse(&bytes).unwrap().into_owned();
    let before = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let applied = before
        .update(
            &update,
            zone::SerialScheme::Increment,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let bound = before.text_bound();
    assert!(
        applied.change.text_bound_after(&before, bound) < Some(bound),
        "the bound falls"
    );
    assert!(
        applied.zone.export().len() > before.export().len(),
        "the text grows"
    );
    let refused = manager.submit_update(command("u1", update), 200);
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("a change that grows the text past a cap is refused: {refused:?}");
    };
    assert!(reason.contains("one zone file holds"), "{reason}");
}

/// A zone past the cap of one file by its export takes no change that only shortens the export:
/// the export after must fit the file, which a checkpoint falls back to. Where it fits, the
/// shorter text passes, though the bound stays past the cap.
#[test]
fn a_zone_past_the_cap_by_its_export_takes_a_shorter_text_only_where_it_fits() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let many: String = (1..=10)
        .map(|last| format!("big IN A 192.0.2.{last}\n"))
        .collect();
    generation(
        &manager,
        "many",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{many}"),
        },
        150,
    );
    let removal = || update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x03big");
    let before = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let after = before
        .update(
            &removal(),
            zone::SerialScheme::Increment,
            std::time::SystemTime::now(),
        )
        .unwrap()
        .zone;
    let export = u64::try_from(after.export().len()).unwrap();
    assert!(export < u64::try_from(before.export().len()).unwrap());
    assert!(after.text_bound() > export, "the bound stays past the cap");
    manager.set_room_for_tests(export - 1, u64::MAX);
    let refused = manager.submit_update(command("u1", removal()), 200);
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "a shorter export past the file is refused: {refused:?}"
    );
    // The export after must fit the set too, with every other file of the revision.
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let path = std::path::PathBuf::from("zones/example-test/records.zone");
    let file = record
        .manifest
        .iter()
        .find(|entry| entry.path == path)
        .unwrap()
        .bytes;
    let others = record.manifest.iter().map(|entry| entry.bytes).sum::<u64>() - file;
    manager.set_room_for_tests(export, others + export - 1);
    let refused = manager.submit_update(command("u2", removal()), 205);
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "a shorter export past the set is refused: {refused:?}"
    );
    manager.set_room_for_tests(export, others + export);
    manager
        .submit_update(command("u3", removal()), 210)
        .unwrap();
}

/// A zone that the running revision lists as unmarked serves its files, so it counts one whole
/// master file in the room of the set, as a zone held stopped does: here after a rollback,
/// with its head from before.
#[test]
fn a_zone_listed_unmarked_counts_a_whole_file_in_the_room_of_the_set() {
    let (_dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
    add_room_zone(&manager);
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { .. })
    ));
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let bound = |id: &str| {
        snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == id)
            .unwrap()
            .text_bound()
    };
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    // Room for the add with `example-test` at the bound of its files, and none with a whole
    // file for it.
    let set = total - size("other-test")
        + bound("other-test")
        + (bound("example-test") - size("example-test"))
        + 300;
    manager.set_room_for_tests(4000, set);
    let refused = manager.submit_update(other_command("o1", 7), 400);
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("the unmarked zone takes a whole file: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
}

/// The bound is kept under the digest of the journal up to the head, so another history at the
/// same place does not take it.
#[test]
fn the_kept_bound_names_the_history_of_its_journal() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let Some(Head::At { history, .. }) = manager.head(&example_test()) else {
        panic!("a head at the append");
    };
    assert_eq!(manager.kept_history(&example_test()), Some(history));
}

/// A full set notes the zones with updates due for room, and the tick checkpoints such a zone
/// though it is below every limit and has a policy. Then the add that waited applies. Review
/// found the tick dropping such an entry, so the set stayed full for good.
#[test]
fn the_tick_checkpoints_a_zone_noted_for_room_below_its_limits() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .submit_update(command("u1", add("h1", 1)), 200)
        .unwrap();
    manager.submit_update(other_command("o1", 7), 210).unwrap();
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let other = zone::ZoneId::new("other-test").unwrap();
    let other_bound = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &other)
        .unwrap()
        .text_bound();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let now =
        total + (text_bound(&live) - size("example-test")) + (other_bound - size("other-test"));
    manager.set_room_for_tests(u64::MAX, now + 50);
    let refused = manager.submit_update(command("u2", add("h2", 2)), 220);
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "{refused:?}"
    );
    let ran = manager.run_one_due_checkpoint(300, std::time::Instant::now(), false);
    assert!(
        matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == other),
        "{ran:?}"
    );
    manager
        .submit_update(command("u3", add("h2", 2)), 310)
        .unwrap();
    assert!(serves(&live, "h2"));
}

/// The room of the set of the running revision, as the writers count it.
fn running_room(manager: &ConfigManager, live: &Live) -> u64 {
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    manager.running_set(&record, true).unwrap()
}

/// A note file of `bytes` octets, for a generation of a known size.
fn sized_note(name: &str, bytes: usize) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("notes/{name}.md")),
        content: "x".repeat(bytes),
    }
}

/// The real bytes of the files of the running revision.
fn real_bytes(manager: &ConfigManager, live: &Live) -> u64 {
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    record.manifest.iter().map(|entry| entry.bytes).sum()
}

/// An edit of the operator that raises the room of the set past the whole configuration is
/// refused, writes no generation, and notes the zones with updates due. The same edit passes
/// where no zone has updates past its base, because then only the real bytes count, and a
/// smaller edit passes.
#[test]
fn an_edit_that_raises_the_room_of_the_set_past_the_whole_is_refused() {
    let (_dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    // No zone with updates: the real bytes alone, which fit.
    generation(&manager, "fits", sized_note("fits", 1000), 150);
    manager
        .submit(
            super::super::tests::command(
                "gone",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/fits.md"),
                },
            ),
            160,
        )
        .unwrap();

    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    assert!(running_room(&manager, &live) > real_bytes(&manager, &live) + 500);
    let revision = manager.generations.current().unwrap();
    let refused = manager.submit(
        super::super::tests::command("big", sized_note("big", 1000)),
        210,
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    assert!(
        error
            .to_string()
            .contains("once each zone with updates is checkpointed"),
        "{error}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no generation"
    );
    assert!(due(&manager), "the zone with updates is due");
    generation(&manager, "small", sized_note("small", 10), 220);
}

/// The text of a refusal that is a refusal of the configuration.
fn invalid(refused: Result<impl std::fmt::Debug, CommandError>) -> String {
    match refused {
        Err(CommandError::Invalid(error)) => error.to_string(),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// The dry run says what the save says. Each change is
/// checked, then saved, and both answer the same, written here by hand: a value out of its
/// range, a refusal of the hook that binds nothing, a stale `If-Match`, a `[[forward]]` at a
/// cut that an update removed, a good change and the same change again. The hooks stand for
/// those of the binary: the preflight runs the check, then binds. A change that is not a hand
/// edit is refused by the dry run alone.
#[test]
fn a_dry_run_says_what_the_save_says() {
    crate::command::hand_edit::uncheck_hand_edits();
    let refuses = |snapshot: &crate::live::Snapshot| match snapshot.server.max_retries() {
        7 => Err(crate::MachineRefusal::Certificate(
            "the certificate does not read".to_string(),
        )),
        _ => Ok(()),
    };
    // The revision of each snapshot that the hook of the dry run sees.
    let judged: Arc<std::sync::Mutex<Vec<u64>>> = Arc::default();
    let seen = Arc::clone(&judged);
    let (_dir, manager, _live) = serving_with(|manager| {
        manager
            .with_preflight(Box::new(refuses))
            .with_check(Box::new(move |snapshot: &crate::Snapshot| {
                seen.lock().unwrap().push(snapshot.revision);
                refuses(snapshot)
            }))
    });
    let set = |name: &str, value: &str| {
        super::super::tests::command(
            name,
            Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: "max_retries".into(),
                value: value.into(),
            },
        )
    };
    for (value, says) in [
        ("11", "max_retries"),
        ("7", "the certificate does not read"),
    ] {
        let checked = invalid(manager.check(&set("dry", value), true, 200).outcome);
        assert!(checked.contains(says), "{checked}");
        assert_eq!(invalid(manager.submit(set(value, value), 200)), checked);
    }

    // The tag of the running revision with another record, as from before a restore.
    let current = manager.generations.current().unwrap().expect("a revision");
    let mut stale = set("stale", "4");
    let mut other = super::super::tests::against(&manager, current);
    other.tags[0].record[0] ^= 1;
    stale.revision = Some(other);
    for answer in [
        manager.check(&stale, true, 210).outcome.map(drop),
        manager.submit(stale, 210).map(drop),
    ] {
        let said = format!("revision {current}");
        assert!(
            matches!(&answer, Err(CommandError::Stale { submitted, .. }) if *submitted == said),
            "{answer:?}"
        );
    }

    let checked = manager.check(&set("dry", "4"), true, 220).outcome.unwrap();
    let crate::CheckedChange::Passed { revision, .. } = checked else {
        panic!("the good change did not pass: {checked:?}");
    };
    assert_eq!(revision, Some(current));
    let workers = Payload::Set {
        path: std::path::PathBuf::from("node.toml"),
        setting: "udp_workers".into(),
        value: "3".into(),
    };
    let checked = manager
        .check(&super::super::tests::command("dry", workers), true, 220)
        .outcome;
    let Ok(crate::CheckedChange::Passed { node, .. }) = checked else {
        panic!("the change of node.toml did not pass: {checked:?}");
    };
    let three = std::num::NonZeroUsize::new(3).map(crate::node::Workers::Fixed);
    assert_eq!(Some(node.udp_workers()), three, "the node of the change");
    let applied = manager.submit_if_changed(set("good", "4"), 220).unwrap();
    // The three refused saves above spent numbers, so the save is not the revision after the
    // running one. The dry runs of the refusal of the hook and of the good change judged the
    // number that their saves got.
    assert_eq!(applied.revision, current + 4);
    let judged = judged.lock().unwrap().clone();
    assert_eq!(judged, [current + 2, current + 4, current + 4]);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    let again = manager.check(&set("dry", "4"), true, 230).outcome.unwrap();
    assert!(
        matches!(again, crate::CheckedChange::Unchanged { revision } if revision == applied.revision),
        "{again:?}"
    );
    let repeated = manager.submit_if_changed(set("again", "4"), 230);
    assert!(
        matches!(&repeated, Err(CommandError::AlreadyApplied(done)) if done.revision == applied.revision),
        "{repeated:?}"
    );

    // A `[[forward]]` at a cut that an update removed, which the replay of the journal refuses.
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    let cut = super::super::tests::replace("zones/example-test/records.zone", &delegated);
    generation(&manager, "cut", cut, 240);
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager.submit_update(command("u1", delete), 250).unwrap();
    let forward = super::super::tests::replace(
        "server.toml",
        "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
    );
    let checked = invalid(
        manager
            .check(
                &super::super::tests::command("dry", forward.clone()),
                true,
                260,
            )
            .outcome,
    );
    assert!(checked.contains("forward"), "{checked}");
    let saved = manager.submit(super::super::tests::command("forward", forward), 260);
    assert_eq!(invalid(saved), checked);

    let head = manager.journal_head(&example_test()).unwrap();
    for payload in [
        Payload::Rollback { to: 1 },
        Payload::Checkpoint {
            zone: example_test(),
            head,
        },
    ] {
        let refused = invalid(
            manager
                .check(&super::super::tests::command("dry", payload), true, 270)
                .outcome,
        );
        assert!(
            refused.contains("a dry run checks a change of the files"),
            "{refused}"
        );
    }
    // A payload that makes no revision meets the words of its save.
    let checked = invalid(
        manager
            .check(&command("u2", add("b", 2)), true, 280)
            .outcome,
    );
    assert!(
        checked.contains("an update of a zone changes no file"),
        "{checked}"
    );
    assert_eq!(
        invalid(manager.submit(command("u2", add("b", 2)), 280)),
        checked
    );

    // A manager that is stopping refuses both.
    manager.close();
    for answer in [
        manager.check(&set("dry", "5"), true, 290).outcome.map(drop),
        manager.submit(set("closed", "5"), 290).map(drop),
    ] {
        assert!(matches!(answer, Err(CommandError::Stopping)), "{answer:?}");
    }

    // A thaw whose append failed waits for the start, and holds back both.
    let (dir, manager, _live, frozen) = frozen_serving();
    // A command in the ledger, whose key the thaw that waits still holds back, as the record
    // of its save comes after the thaw.
    manager.submit(set("early", "3"), 390).unwrap();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let checked = invalid(manager.check(&set("dry", "5"), true, 410).outcome);
    assert!(
        checked.contains("a thaw of zone example-test waits for the start to append it"),
        "{checked}"
    );
    assert_eq!(invalid(manager.submit(set("waiting", "5"), 410)), checked);
    assert_eq!(
        invalid(manager.check(&set("early", "3"), false, 410).outcome),
        checked
    );
    assert_eq!(invalid(manager.submit(set("early", "3"), 410)), checked);
}

/// A dry run for a save with a key answers as that save: a key that names a command gets the
/// answer of its repeat, applied or refused, and a key that names none runs every check, though
/// the change writes what runs, where the dry run without a key answers unchanged. It records
/// nothing, so the save of a key that a dry run checked makes its revision. The answer says
/// where a zone owes the result of a change of records.
#[test]
fn a_keyed_dry_run_answers_as_the_keyed_save() {
    let (dir, manager, _live) = serving();
    let set = |name: &str, value: &str| {
        super::super::tests::command(
            name,
            Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: "max_retries".into(),
                value: value.into(),
            },
        )
    };
    let applied = manager.submit(set("first", "4"), 200).unwrap();
    let refused = invalid(manager.submit(set("bad", "11"), 210));
    let before = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );

    for answer in [
        manager
            .check(&set("first", "4"), false, 220)
            .outcome
            .map(drop),
        manager.submit(set("first", "4"), 220).map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyApplied(done)) if *done == applied),
            "{answer:?}"
        );
    }
    // A repeat of a refused change gets that refusal, with a key and without, as the save of
    // it does: the keyless save of the same body against the same revision is the same
    // command.
    for answer in [
        manager
            .check(&set("bad", "11"), false, 220)
            .outcome
            .map(drop),
        manager.submit(set("bad", "11"), 220).map(drop),
        manager
            .check(&set("bad", "11"), true, 220)
            .outcome
            .map(drop),
        manager.submit_if_changed(set("bad", "11"), 220).map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyFailed { problem, .. }) if refused.contains(problem.as_str())),
            "{answer:?}"
        );
    }
    // The same change under a key that names nothing: no shortcut, where the dry run without
    // a key answers unchanged.
    let unkeyed = manager.check(&set("other", "4"), true, 220);
    assert!(
        matches!(unkeyed.outcome, Ok(crate::CheckedChange::Unchanged { revision }) if revision == applied.revision),
        "{unkeyed:?}"
    );
    assert!(!unkeyed.results_owed);
    let keyed = manager.check(&set("fresh", "4"), false, 220);
    assert!(
        matches!(
            keyed.outcome,
            Ok(crate::CheckedChange::Passed { revision: Some(revision), .. })
                if revision == applied.revision
        ),
        "{keyed:?}"
    );
    assert!(!keyed.results_owed);
    let after = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    assert!(before == after, "a keyed dry run wrote something");
    // The key stayed free: its save makes a revision of the same content.
    let saved = manager.submit(set("fresh", "4"), 230).unwrap();
    assert!(saved.revision > applied.revision, "{saved:?}");

    // A stale `If-Match` without a key, refused by its save: its repeat gets that refusal.
    let current = manager.generations.current().unwrap().expect("a revision");
    let stale = || {
        let mut stale = set("stale", "5");
        let mut other = super::super::tests::against(&manager, current);
        other.tags[0].record[0] ^= 1;
        stale.revision = Some(other);
        stale
    };
    let first = manager.submit_if_changed(stale(), 240);
    assert!(
        matches!(first, Err(CommandError::Stale { .. })),
        "{first:?}"
    );
    for answer in [
        manager.check(&stale(), true, 250).outcome.map(drop),
        manager.submit_if_changed(stale(), 250).map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyFailed { .. })),
            "{answer:?}"
        );
    }
}

/// A dry run says where the try of the save can change its answer: a zone owes a result of its
/// own that the try settles. That holds for a refusal as for a pass. An entry of every zone,
/// which the try holds as it is, says nothing, and neither does no entry.
#[test]
fn a_dry_run_says_where_the_try_of_the_save_can_change_it() {
    let (_dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let big = || super::super::tests::command("big", sized_note("big", 1000));
    let small = || super::super::tests::command("small", sized_note("small", 10));
    assert!(!manager.check(&small(), true, 210).results_owed);

    manager.owed.lock().unwrap().insert(
        None,
        crate::command::Owed::Unread {
            row: "the test's".into(),
        },
    );
    let every = manager.check(&small(), true, 210);
    assert!(!every.results_owed, "{every:?}");
    manager.owed.lock().unwrap().clear();

    let room = "once each zone with updates is checkpointed";
    let refused = manager.check(&big(), true, 215);
    assert!(
        matches!(&refused.outcome, Err(CommandError::Invalid(error)) if error.to_string().contains(room)),
        "{refused:?}"
    );
    assert!(!refused.results_owed);

    // The zone owes a result that the try settles. The dry run judges the zone as it holds
    // it, owing, so the room passes, and the save settles it first and refuses. The answer
    // says so, on a refusal as on a pass.
    let head = manager.head(&example_test()).unwrap();
    manager.owe_audited_change_for_tests(&example_test(), head);
    let out_of_range = super::super::tests::command(
        "range",
        Payload::Set {
            path: std::path::PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "11".into(),
        },
    );
    let refused = manager.check(&out_of_range, true, 220);
    assert!(
        matches!(&refused.outcome, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert!(
        refused.results_owed,
        "a refusal said nothing of the owed result"
    );
    let passed = manager.check(&big(), true, 220);
    assert!(
        matches!(passed.outcome, Ok(crate::CheckedChange::Passed { .. })) && passed.results_owed,
        "{passed:?}"
    );
    let saved = invalid(manager.submit(big(), 230));
    assert!(saved.contains(room), "{saved}");
}

/// A dry run over a journal that the next start stops logs no error that the zone is stopped,
/// because it stops nothing, and it passes. The save of the same change is the control: it
/// logs the stop.
#[test]
fn a_dry_run_over_a_damaged_journal_says_no_zone_is_stopped() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, last) in [("o1", 26), ("o2", 27)] {
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        let more = update_in(OTHER, &address, b"\x04more");
        manager
            .submit_update(command_other(name, more), 200)
            .unwrap();
    }
    damage_other(&dir);
    let note = || super::super::tests::command("note", sized_note("note", 10));
    let mut checked = None;
    let logged = warnings("the zone is stopped", || {
        checked = Some(manager.check(&note(), true, 210).outcome);
    });
    assert_eq!(logged, 0, "the dry run logged a stop");
    assert!(
        matches!(checked, Some(Ok(crate::CheckedChange::Passed { .. }))),
        "{checked:?}"
    );
    let logged = warnings("the zone is stopped", || {
        manager.submit(note(), 220).unwrap();
    });
    assert_eq!(logged, 1, "the save logged no stop");
}

/// A dry run keeps nothing: no file of either root, no row, no revision, no zone noted due for
/// room and no bound of a text, whether it passes or is refused. The save of the same change is
/// the control: it notes the zone due, and it keeps a bound.
#[test]
fn a_dry_run_keeps_nothing() {
    let (dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager.checkpoints.lock().unwrap().texts.clear();
    let before = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    let big = || super::super::tests::command("big", sized_note("big", 1000));
    let small = || super::super::tests::command("small", sized_note("small", 10));
    let refused = invalid(manager.check(&big(), true, 210).outcome);
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    let passed = manager.check(&small(), true, 210).outcome.unwrap();
    assert!(
        matches!(passed, crate::CheckedChange::Passed { .. }),
        "{passed:?}"
    );
    let after = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    assert!(before == after, "the dry run wrote something");
    assert!(!due(&manager), "the dry run noted the zone due for room");
    assert!(
        manager.checkpoints.lock().unwrap().texts.is_empty(),
        "the dry run kept the bound of a text"
    );

    assert_eq!(invalid(manager.submit(big(), 220)), refused);
    assert!(due(&manager), "the save noted the zone due for room");
    manager.checkpoints.lock().unwrap().due.clear();
    manager.checkpoints.lock().unwrap().texts.clear();
    manager.submit(small(), 230).unwrap();
    assert!(
        !manager.checkpoints.lock().unwrap().texts.is_empty(),
        "the save kept no bound"
    );
}

/// A generation that does not raise the room of the set passes, even past the whole, so an
/// operator can always make the configuration smaller.
#[test]
fn an_edit_that_lowers_the_room_of_the_set_passes_past_the_whole() {
    let (_dir, manager, live) = serving();
    generation(&manager, "note", sized_note("old", 2000), 150);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let before = running_room(&manager, &live);
    manager.set_room_for_tests(u64::MAX, before - 3000);
    let refused = manager.submit(
        super::super::tests::command("more", sized_note("more", 1)),
        210,
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    manager
        .submit(
            super::super::tests::command(
                "less",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/old.md"),
                },
            ),
            220,
        )
        .unwrap();
}

/// A thaw whose files raise the room of the set past the whole is refused, and the zone stays
/// frozen.
#[test]
fn a_thaw_past_the_room_of_the_set_is_refused() {
    let (dir, manager, live, frozen) = frozen_serving();
    manager.set_room_for_tests(u64::MAX, running_room(&manager, &live) + 100);
    let comment = format!("; {}\n", "c".repeat(4000));
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), &comment),
    )
    .unwrap();
    let refused = manager.thaw(
        &example_test(),
        id("thaw-1"),
        operator(),
        400,
        crate::ThawSerial::AsWritten,
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the thaw is refused: {refused:?}");
    };
    assert!(
        error
            .to_string()
            .contains("once each zone with updates is checkpointed"),
        "{error}"
    );
    assert!(example_served(&live).frozen().is_some(), "still frozen");
}

/// A zone held stopped counts one whole master file in the room of the set of a generation, so
/// an edit that fits without it is refused with it.
#[test]
fn a_zone_held_stopped_counts_a_whole_file_in_the_room_of_a_generation() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    let other = zone::ZoneId::new("other-test").unwrap();
    let set = running_room(&manager, &live) + 200;
    manager.set_room_for_tests(4000, set);
    manager.stopped.lock().unwrap().insert(
        other.clone(),
        std::sync::Arc::from("a test holds it stopped"),
    );
    let refused = manager.submit(
        super::super::tests::command("n1", sized_note("n1", 100)),
        200,
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    manager.stopped.lock().unwrap().remove(&other);
    generation(&manager, "n2", sized_note("n2", 100), 210);
}

/// A zone that the new marks list as unmarked counts one whole master file in the room of the
/// set of a generation: here after a rollback, which lists the zone.
#[test]
fn a_zone_listed_unmarked_counts_a_whole_file_in_the_room_of_a_generation() {
    let (_dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let real = real_bytes(&manager, &live);
    manager.set_room_for_tests(4000, real + 1000);
    let refused = manager.submit(
        super::super::tests::command("n1", sized_note("n1", 100)),
        400,
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    // The refusal names the zone and what frees it, and promises no checkpoint for it.
    let error = error.to_string();
    assert!(
        error.contains("example-test") && error.contains("tadoru zone checkpoint <zone-id>"),
        "{error}"
    );
    assert!(!error.contains("noted due"), "{error}");
}

/// With no live snapshot of the running revision, as in the command line and at the reconcile
/// of a start, an edit that does not raise the count still passes past the whole, and one that
/// raises it is still refused: the count of the running revision has a lower bound from its
/// own files.
#[test]
fn with_no_live_snapshot_an_edit_that_lowers_the_room_still_passes() {
    for starting in [false, true] {
        let (_dir, mut manager, live) = serving();
        generation(&manager, "old", sized_note("old", 3000), 150);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let before = running_room(&manager, &live);
        manager.set_room_for_tests(u64::MAX, before - 4000);
        manager.live = starting.then(|| Arc::new(Live::starting()));
        let refused = manager.submit(
            super::super::tests::command("more", sized_note("more", 10)),
            210,
        );
        assert!(
            matches!(refused, Err(CommandError::Invalid(_))),
            "{refused:?}"
        );
        manager
            .submit(
                super::super::tests::command(
                    "less",
                    Payload::DeleteFile {
                        path: std::path::PathBuf::from("notes/old.md"),
                    },
                ),
                220,
            )
            .unwrap_or_else(|error| panic!("starting {starting}: {error}"));
    }
}

/// How many times this thread warned that a rollback or a restore passes the room of the set.
fn room_warnings() -> usize {
    super::super::room::ROOM_WARNINGS.with(std::cell::Cell::get)
}

/// A rollback past the room of the set activates with a warning: a rollback is the way out of
/// a bad revision. The rollback lists the zone with updates, which then counts a whole file.
/// After it, an update that grows another zone is refused by the room of the writers.
#[test]
fn a_rollback_past_the_room_of_the_set_warns_and_activates() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    generation(&manager, "big", sized_note("big", 4000), 160);
    let with_big = manager.generations.current().unwrap().unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit(
            super::super::tests::command(
                "gone",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/big.md"),
                },
            ),
            210,
        )
        .unwrap();
    manager.set_room_for_tests(4000, running_room(&manager, &live) + 100);
    let warned = room_warnings();
    generation(&manager, "back", Payload::Rollback { to: with_big }, 300);
    assert_eq!(room_warnings(), warned + 1, "one warning");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(with_big + 2),
        "activated"
    );
    let refused = manager.submit_update(other_command("o1", 7), 310);
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("a growing update after the warning is refused: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
}

/// Past the whole, an edit that lowers the count passes, and the next edit is held to the
/// count after it, so a sequence of edits cannot climb back up.
#[test]
fn a_sequence_of_edits_past_the_whole_cannot_climb_back() {
    let (_dir, manager, live) = serving();
    generation(&manager, "old", sized_note("old", 3000), 150);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let first = running_room(&manager, &live);
    manager.set_room_for_tests(u64::MAX, first - 4000);
    manager
        .submit(
            super::super::tests::command(
                "less",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/old.md"),
                },
            ),
            210,
        )
        .unwrap();
    // Below the count before the first edit, and above the count after it.
    let refused = manager.submit(
        super::super::tests::command("back", sized_note("back", 2000)),
        220,
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
}

/// A rollback that lowers the count but leaves it past the whole still warns: the escape
/// keeps an operator able to make the configuration smaller, and a way out of a bad revision
/// says where it stands.
#[test]
fn a_rollback_that_lowers_the_room_past_the_whole_still_warns() {
    let (_dir, manager, live) = serving();
    let first = manager.generations.current().unwrap().unwrap();
    generation(&manager, "big", sized_note("big", 4000), 150);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager.set_room_for_tests(4000, running_room(&manager, &live) - 6000);
    let warned = room_warnings();
    generation(&manager, "back", Payload::Rollback { to: first }, 300);
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// A frozen zone with updates is not noted due, and the refusal says that its room waits for
/// its thaw.
#[test]
fn a_refusal_says_that_the_room_of_a_frozen_zone_waits_for_its_thaw() {
    let (_dir, manager, live, _frozen) = frozen_serving();
    manager.set_room_for_tests(u64::MAX, running_room(&manager, &live) + 100);
    let refused = manager.submit(
        super::super::tests::command("big", sized_note("big", 1000)),
        400,
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    let error = error.to_string();
    assert!(
        error.contains("frozen") && error.contains("example-test"),
        "{error}"
    );
    assert!(!error.contains("noted due"), "{error}");
    assert!(!due(&manager), "the frozen zone is not due");
}

/// The recovery of a staged revision that a build before this check staged past the room
/// warns and activates, so a start never fails on it.
#[test]
fn the_recovery_of_a_staged_revision_past_the_room_warns_and_activates() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    super::super::CRASH_BEFORE.with(|crash| crash.set(Some(super::super::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            super::super::tests::command("big", sized_note("big", 4000)),
            210,
        )
    }));
    assert!(crashed.is_err(), "the crash came");
    super::super::CRASH_BEFORE.with(|crash| crash.set(None));
    let staged = manager.generations.current().unwrap();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    manager.recover(300).unwrap();
    assert_ne!(manager.generations.current().unwrap(), staged, "activated");
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// An adoption past the room of the set, as a restore submits it with the server stopped,
/// activates with a warning: a refusal there would leave no way to the restored revision.
#[test]
fn an_adoption_past_the_room_of_the_set_warns_and_activates() {
    let (_dir, mut manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    // The restore runs with no live pointer, so the room of the running revision is unknown.
    manager.live = None;
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    let before = manager.generations.current().unwrap();
    manager
        .submit(super::super::tests::command("adopt", Payload::Adopt), 300)
        .unwrap();
    assert_ne!(manager.generations.current().unwrap(), before, "activated");
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// A checkpoint is never refused by the room of the set, even past the whole and where the
/// room of the running revision is unknown: it never leaves the count past the whole.
#[test]
fn a_checkpoint_is_never_refused_by_the_room_of_the_set() {
    let (_dir, mut manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager.live = None;
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    assert_eq!(room_warnings(), warned, "not counted");
}

/// A generation that leaves a zone with updates as it was counts no bound again: the bound
/// that the update carried serves.
#[test]
fn a_generation_counts_no_bound_that_an_update_carried() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let counts = || super::super::room::TEXT_COUNTS.with(std::cell::Cell::get);
    let start = counts();
    generation(&manager, "n1", sized_note("n1", 10), 210);
    generation(&manager, "n2", sized_note("n2", 10), 220);
    assert_eq!(counts(), start, "no count");
}

/// A zone held stopped counts one whole master file in the room of the set, because the zone
/// served lacks its journal: the update of another zone that fits without it is refused with
/// it.
#[test]
fn a_zone_held_stopped_counts_a_whole_file_in_the_room_of_the_set() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    let other = zone::ZoneId::new("other-test").unwrap();
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let file_cap = 4000;
    let set = total - size("example-test") + text_bound(&live) + 400;
    assert!(file_cap - size("other-test") > 400);
    manager.set_room_for_tests(file_cap, set);
    manager.stopped.lock().unwrap().insert(
        other.clone(),
        std::sync::Arc::from("a test holds it stopped"),
    );
    let refused = manager.submit_update(command("u1", add("h1", 1)), 200);
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("the stopped zone takes its room: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
    manager.stopped.lock().unwrap().remove(&other);
    manager
        .submit_update(command("u2", add("h1", 1)), 210)
        .unwrap();
}

/// The room of the set counts every zone with updates past its base: two zones that each fit
/// alone refuse the update that their sum passes, and a checkpoint of one, which writes no more
/// than its room, makes the room for the other.
#[test]
fn the_room_of_the_set_counts_every_zone_with_updates() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .submit_update(command("u1", add("h1", 1)), 200)
        .unwrap();
    manager.submit_update(other_command("o1", 7), 210).unwrap();

    // The set as the room counts it now: every file, and each zone at its bound in place of
    // its file.
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let other = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "other-test")
        .unwrap()
        .text_bound();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let other_room = other - size("other-test");
    let now = total + (text_bound(&live) - size("example-test")) + other_room;
    assert!(
        other_room > 200,
        "the other zone takes more than an add: {other_room}"
    );
    manager.set_room_for_tests(u64::MAX, now + 50);
    let refused = manager.submit_update(command("u2", add("h2", 2)), 220);
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("an update past the room of the set is refused: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");

    made(manager.checkpoint(
        &zone::ZoneId::new("other-test").unwrap(),
        crate::command::tests::by_hand(),
        230,
    ));
    manager
        .submit_update(command("u3", add("h2", 2)), 240)
        .unwrap();
    assert!(serves(&live, "h2"));
}

/// A checkpoint keeps the layout of a zone with a long comment after an add, where the kept
/// text fits one master file and the set that the other zones leave. Past the set it writes
/// the export, which the bound holds.
#[test]
fn a_checkpoint_keeps_its_layout_where_it_fits_and_writes_the_export_past_the_set() {
    let kept = |set: Option<u64>| {
        let (_dir, manager, live) = serving();
        // The comment comes by a hand edit, before any update, which a test lets through.
        crate::command::hand_edit::uncheck_hand_edits();
        let records = format!("{ZONE_RECORDS}; {}\\n", "c".repeat(4000));
        generation(
            &manager,
            "long-comment",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records.clone(),
            },
            150,
        );
        assert!(text_bound(&live) < u64::try_from(records.len()).unwrap());
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        if let Some(set) = set {
            manager.set_room_for_tests(u64::MAX, set);
        }
        let applied =
            made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
        let files = manager.files_of(applied.revision).unwrap();
        let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
        assert!(serves(&live, "h1"));
        let text = String::from_utf8_lossy(text).into_owned();
        (
            text.contains("cccc"),
            text.len() as u64 <= text_bound(&live),
        )
    };
    assert!(kept(None).0, "the comment stays");
    let (comment, within) = kept(Some(1500));
    assert!(!comment && within, "past the set, the export");
}

/// The other zone of the tests of the room: `other.test`, with the files of `example.test`.
pub(in crate::command) fn add_room_zone(manager: &ConfigManager) {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        manager,
        "add-other",
        Payload::Batch(vec![
            file(
                "zone.toml",
                &ZONE_META.replace("example.test", "other.test"),
            ),
            file(
                "records.zone",
                &ZONE_RECORDS.replace("example.test", "other.test"),
            ),
        ]),
        150,
    );
}

/// The update `name` of `a.other.test`, A 192.0.2.`last`.
pub(in crate::command) fn other_command(name: &str, last: u8) -> Command {
    let mut change = command(name, other_update(last));
    if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
        *zone = zone::ZoneId::new("other-test").unwrap();
    }
    change.origin = ChangeOrigin::DynamicUpdate {
        zone: "other-test".into(),
    };
    change
}

/// A zone over the cap of one master file before any writer counted it shrinks by an update,
/// and its checkpoint keeps no layout past that cap, so it writes the export.
#[test]
fn a_checkpoint_of_a_zone_over_the_cap_writes_no_layout_past_it() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let comment = format!("; {}\n", "c".repeat(4000));
    let records = format!("{ZONE_RECORDS}old IN A 192.0.2.9\n{comment}");
    generation(
        &manager,
        "over-the-cap",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: records,
        },
        150,
    );
    manager.set_room_for_tests(2000, u64::MAX);
    let removal = update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 9], b"\x03old");
    manager.submit_update(command("u1", removal), 200).unwrap();
    assert!(!serves(&live, "old"));
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    assert!(text.len() <= 2000, "{}", String::from_utf8_lossy(text));
}

/// A checkpoint by hand records the origin that its caller gives, where the tick records the
/// zone. It refuses while the ledger holds a command that a start settles first, as a freeze
/// does, because a revision before that would leave the command overtaken. It refuses a
/// running revision whose files do not match their record before its fast path of a zone at
/// its files. Review found all three.
#[test]
fn a_checkpoint_by_hand_records_its_origin_and_refuses_what_a_start_settles_first() {
    let by_hand = crate::command::tests::by_hand;
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let applied = made(manager.checkpoint(&example_test(), by_hand(), 300));
    let row = manager.control.get(&applied.id).unwrap().unwrap();
    assert_eq!(row.origin, by_hand());

    manager
        .submit_update(command("u2", add("b", 2)), 310)
        .unwrap();
    super::super::CRASH_BEFORE.with(|crash| crash.set(Some(super::super::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            super::super::tests::command("staged", sized_note("staged", 10)),
            320,
        )
    }));
    assert!(crashed.is_err(), "the crash came");
    super::super::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()));
    let before = manager.generations.current().unwrap();
    let error = manager
        .checkpoint(&example_test(), by_hand(), 330)
        .unwrap_err();
    assert!(
        matches!(error, crate::CommandError::Unfinished { .. }),
        "a typed refusal: {error}"
    );
    let error = error.to_string();
    assert!(error.contains("recovery has not settled it"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), before);
    manager.recover(340).unwrap();
    assert_ne!(manager.generations.current().unwrap(), before, "activated");

    // The zone at its files, so the next checkpoint takes the fast path.
    made(manager.checkpoint(&example_test(), by_hand(), 345));
    let revision = manager.generations.current().unwrap().unwrap();
    let file = manager
        .generations
        .directory(revision)
        .join("zones/example-test/zone.toml");
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str("# changed in place\n");
    std::fs::write(&file, text).unwrap();
    let error = manager
        .checkpoint(&example_test(), by_hand(), 350)
        .unwrap_err()
        .to_string();
    assert!(error.contains("zone.toml"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
}

/// A checkpoint by hand of a zone whose state a later change or a start settles is a typed
/// conflict, never a configuration that does not validate: a zone that this process holds
/// stopped, and a frozen zone. Review found both answered as `invalid-configuration`.
#[test]
fn a_checkpoint_by_hand_names_the_state_of_the_zone_in_its_way() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test stops it"));
    let error = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
        .unwrap_err();
    assert!(
        matches!(error, crate::CommandError::ZoneState(_)),
        "{error}"
    );
    manager.stopped.lock().unwrap().clear();
    manager
        .freeze(&example_test(), id("freeze-1"), operator(), 310)
        .unwrap();
    let error = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 320)
        .unwrap_err();
    assert!(matches!(error, crate::CommandError::Frozen(_)), "{error}");
}

/// A checkpoint is refused for a zone that it cannot bind: one with nothing past its base, one
/// that this process holds stopped, one whose last update did not settle, and one whose
/// journal moved since the checkpoint was asked for. A zone with no journal is refused before
/// a revision is spent.
#[test]
fn a_checkpoint_is_refused_for_a_zone_it_cannot_bind() {
    let refusal = |manager: &ConfigManager, words: &str| {
        let error = manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
            .expect_err(words);
        assert!(error.to_string().contains(words), "{words}: {error}");
    };
    // No revision is spent where the refusal comes before the row.
    let spent = |manager: &ConfigManager| manager.control.revisions(None, 10).unwrap().len();
    let (dir, manager, _live) = serving();
    let before = spent(&manager);
    refusal(&manager, "it has no journal");
    assert_eq!(spent(&manager), before);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    drop(Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap());
    refusal(&manager, "nothing in its journal is past the base");
    assert_eq!(spent(&manager), before);
    // A journal with history that nothing places against the files is refused with the reason
    // of the reading.
    let (unplaced, other, _live) = serving();
    let unplaced_header = Header {
        id: new_id(),
        ..header.clone()
    };
    let mut made = Journal::create(
        &unplaced.path().join("state").join(crate::zones::DIR),
        &unplaced_header,
    )
    .unwrap();
    made.append(&Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 1,
        command: [5; 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(made);
    refusal(&other, "does not say that the journal was made");
    // Once a generation marks the empty journal at its base, the checkpoint is done already.
    generation(&manager, "note", note(), 250);
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300),
        Ok(super::super::Checkpointed::Already { .. })
    ));

    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    refusal(&manager, "the zone is stopped");
    // A checkpoint submitted as a command is refused the same way.
    let head = manager.journal_head(&example_test()).unwrap();
    let direct = |name: &str, head| Command {
        id: id(name),
        origin: origin(),
        revision: None,
        payload: Payload::Checkpoint {
            zone: example_test(),
            head,
        },
    };
    let error = manager.submit(direct("direct", head), 300).unwrap_err();
    assert!(error.to_string().contains("the zone is stopped"), "{error}");
    manager.stopped.lock().unwrap().clear();
    let before = spent(&manager);
    let known = manager.control.places_of(&id("u1")).unwrap()[0];
    manager
        .heads
        .lock()
        .unwrap()
        .insert(example_test(), Head::Unsettled { known });
    refusal(&manager, "did not settle");
    manager.heads.lock().unwrap().clear();
    assert_eq!(spent(&manager), before);

    let mut stale = head;
    stale.sequence = 0;
    let error = manager
        .submit(direct("stale", stale), 300)
        .expect_err("the journal moved");
    assert!(error.to_string().contains("moved since"), "{error}");
    // A torn tail is no head to checkpoint, until the next start cuts it.
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(journal(&dir), &torn).unwrap();
    refusal(&manager, "ends in a torn append");
    std::fs::write(journal(&dir), &whole).unwrap();
    assert!(
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 310)
            .is_ok()
    );
}

/// A checkpoint that fails after its row is no answer for the next one: the second attempt at
/// the same head is a command of its own, and it is made.
#[test]
fn a_checkpoint_that_failed_after_its_row_is_tried_again() {
    let (_dir, manager, _live) = serving();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let failing = Arc::clone(&fail);
    let manager = manager.with_preflight(Box::new(move |_: &crate::Snapshot| {
        if failing.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::MachineRefusal::Bind(
                "a preflight that fails once".to_string(),
            ));
        }
        Ok(())
    }));
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let error = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
        .unwrap_err();
    assert!(error.to_string().contains("fails once"), "{error}");
    assert!(
        !fail.load(std::sync::atomic::Ordering::SeqCst),
        "the row was written"
    );
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 310));
}

/// A rollback to the generation before a checkpoint lists the zone again at the same head, and
/// the next checkpoint binds the journal to the files it put back: the history that those files
/// lack is not served, as the maintainer decided, and the zone takes the next update.
#[test]
fn a_checkpoint_after_a_rollback_binds_the_files_put_back() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let before = manager.generations.current().unwrap().unwrap();
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    generation(&manager, "back", Payload::Rollback { to: before }, 310);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running).1, "the rollback lists the zone");

    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 320));
    let (marks, listed) = marks_at(&manager, applied.revision);
    assert!(!listed);
    assert_eq!(marks.expect("marked").base.sequence, 1);
    assert!(
        !serves(&live, "a"),
        "the history that the files lack is dropped"
    );
    manager
        .submit_update(command("u2", add("b", 2)), 400)
        .unwrap();
    assert!(serves(&live, "b"));
    assert_eq!(transactions(&dir).last().map(|t| t.0), Some(2));
}

/// A checkpoint first finishes what a writer of the journal left: a `.new` that no
/// ledger row names goes aside, and a `.new` that the ledger records as the current journal
/// goes into place, with the old file in place or moved aside. The checkpoint then marks the
/// journal in place.
#[test]
fn a_checkpoint_finishes_a_journal_that_a_writer_left() {
    for step in ["written", "recorded", "old moved aside"] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let old = reading.header.id.octets();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: reading.header.base,
            base_checksum: reading.header.base_checksum,
            replacement: Some(zone::journal::Replacement::Cut {
                at: 1,
                from: zone::journal::JournalId::new(old),
            }),
        };
        Journal::copy_new(&zones, &header, &std::fs::read(journal(&dir)).unwrap()).unwrap();
        if step != "written" {
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_replacement(
                    header.id.octets(),
                    "example-test",
                    header.base,
                    header.base_checksum,
                    revision,
                    state::Replacement::Cut { from: old, at: 1 },
                    state::FreezeRead::Unread,
                )
                .unwrap();
        }
        if step == "old moved aside" {
            std::fs::rename(
                journal(&dir),
                zones.join("example-test/updates.jnl.replaced"),
            )
            .unwrap();
        }
        let applied =
            made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
        let marks = marks_at(&manager, applied.revision).0.expect("marked");
        let current = if step == "written" {
            old
        } else {
            header.id.octets()
        };
        assert_eq!(marks.base.journal, current, "{step}");
        assert!(
            !zones.join("example-test/updates.jnl.new").exists(),
            "{step}"
        );
    }
}

/// A checkpoint binds a listed zone to its files where its journal is whole: the zone is no
/// longer listed, its marks are the end of its journal, and it takes the next update.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_binds_a_listed_zone() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    let rename = |from: &str, to: &str| {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("journal_highest", "journal_highest_gone");
    generation_of_files(&manager, "note", note(), 250);
    rename("journal_highest_gone", "journal_highest");
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running).1, "the zone is listed");
    // A start serves the files of the listed zone, and the health report names it.
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    assert!(!manager.zone_states(&live.snapshot()).is_empty());

    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    let (marks, listed) = marks_at(&manager, applied.revision);
    assert!(!listed);
    let marks = marks.expect("the checkpoint marks the zone");
    assert_eq!(marks.base.journal, header.id.octets());
    assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
    assert_eq!(
        manager
            .submit_update(command("u1", add("a", 1)), 400)
            .unwrap(),
        UpdateDone::Applied
    );
}

/// Every file under `dir`, with its bytes, so a test sees that nothing was written.
fn tree(dir: &std::path::Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut walk = vec![dir.to_path_buf()];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk.push(path);
            } else if !path.to_string_lossy().contains(".sqlite") {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// What the ledger holds, by its rows: each command with its state and its revision, and the
/// highest place of each journal. A test compares it before and after a step that must
/// record nothing.
fn ledger(dir: &tempfile::TempDir) -> (Vec<String>, Vec<String>, Vec<String>) {
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let commands = control
        .audit(0, 100_000)
        .unwrap()
        .iter()
        .map(|row| {
            format!(
                "{} {:?} {:?} {:?}",
                row.id, row.state, row.revision, row.problem
            )
        })
        .collect();
    let unfinished = control
        .unfinished()
        .unwrap()
        .iter()
        .map(|row| row.id.to_string())
        .collect();
    (commands, unfinished, control.zones_with_journals().unwrap())
}

/// A manager as `tadoru zone checkpoint` opens it with the server stopped: a live pointer of
/// its own that nothing published into.
fn stopped_manager(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    (manager, live)
}

/// The checkpoint with the server stopped, as [`ConfigManager::checkpoint_with_server_stopped`]
/// makes it for `example-test`.
fn stopped_checkpoint(
    manager: &ConfigManager,
    now: i64,
) -> Result<crate::StoppedCheckpoint, crate::CommandError> {
    manager.checkpoint_with_server_stopped(&example_test(), crate::command::tests::by_hand(), now)
}

/// A checkpoint with the server stopped asks the barrier of a change of records before any
/// read: a zone that owes a result is refused with the barrier, though an unfinished command
/// would refuse it too.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_with_the_server_stopped_asks_the_barrier_first() {
    let (dir, manager, _live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
             generation, received_at, finished_at) \
             VALUES ('u9', NULL, 'api', 'op', 'waits', 'received', NULL, NULL, 50, NULL)",
            [],
        )
        .unwrap();
    drop(manager);
    let (manager, _live) = stopped_manager(&dir);
    let unfinished = stopped_checkpoint(&manager, 300).expect_err("a command waits");
    assert!(
        unfinished.to_string().contains("Start the server once"),
        "{unfinished}"
    );
    manager.owed.lock().unwrap().insert(
        Some(example_test()),
        crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
    );
    let owed = stopped_checkpoint(&manager, 310).expect_err("the zone owes a result");
    assert!(owed.to_string().contains("owes the result"), "{owed}");
}

/// The tick takes a due zone that owes the result of a change of records from the queue alone
/// and refuses it with the barrier, though the pointer of the running revision does not read.
/// Its failure is kept, and it stays failed while it owes the result.
#[test]
fn the_tick_refuses_an_owed_zone_before_it_reads_the_revision() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 100)
        .unwrap();
    manager.note_due_for_tests(&example_test());
    manager.owed.lock().unwrap().insert(
        Some(example_test()),
        crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
    );
    let pointer = dir.path().join("state").join("generations").join("current");
    let kept = std::fs::read(&pointer).unwrap();
    std::fs::write(&pointer, b"not a revision").unwrap();
    assert!(manager.generations.current().is_err());
    let ticked = manager.run_one_due_checkpoint(300, std::time::Instant::now(), false);
    assert!(
        matches!(&ticked, Some((zone, Err(error))) if zone == &example_test()
            && error.to_string().contains("owes the result")),
        "{ticked:?}"
    );
    std::fs::write(&pointer, kept).unwrap();
    let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    assert!(manager.run_one_due_checkpoint(400, later, false).is_none());
    let checkpoints = manager.checkpoints.lock().unwrap();
    assert!(checkpoints.failed.contains_key(&example_test()));
    assert!(!checkpoints.due.contains_key(&example_test()));
}

/// Where every zone owes the result of a change of records, the prune reads nothing, not even
/// the list of the zones: a list that does not read changes nothing.
#[test]
fn a_prune_where_every_zone_owes_reads_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live, _) = due_for_a_prune();
    manager
        .owed
        .lock()
        .unwrap()
        .insert(None, crate::command::Owed::Undecided { command: id("u9") });
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let mode = |mode| {
        std::fs::set_permissions(&zones, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o000);
    let ran = prune_now(&manager);
    mode(0o755);
    assert_eq!(ran, None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A checkpoint with the server stopped keeps the layout of the zone, because it serves the
/// running revision first and so knows the room that the other zones leave, and says so. A
/// checkpoint by hand on a manager that serves nothing has no room, and writes the export.
/// The audit names the person.
#[test]
fn a_checkpoint_with_the_server_stopped_keeps_its_layout_once_the_revision_serves() {
    let kept = |stopped: bool| {
        let (dir, manager, _live) = serving();
        crate::command::hand_edit::uncheck_hand_edits();
        let records = format!("{ZONE_RECORDS}; {}\n", "c".repeat(4000));
        generation(
            &manager,
            "long-comment",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records,
            },
            150,
        );
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, live) = stopped_manager(&dir);
        let applied = if stopped {
            let done = stopped_checkpoint(&manager, 300).unwrap();
            assert!(serves(&live, "h1"), "the served zone holds its journal");
            assert_eq!(done.unserved, None);
            assert!(done.layout_kept);
            made(Ok(done.checkpointed))
        } else {
            made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300))
        };
        let row = manager.control.get(&applied.id).unwrap().unwrap();
        assert_eq!(row.origin, crate::command::tests::by_hand());
        let files = manager.files_of(applied.revision).unwrap();
        let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
        let text = String::from_utf8_lossy(text).into_owned();
        assert!(text.contains("h1"), "the update: {text}");
        text.contains("cccc")
    };
    assert!(kept(true), "served, the comment stays");
    assert!(!kept(false), "with nothing served, the export");
}

/// A checkpoint with the server stopped binds a listed zone, as it does with the server
/// running. The freeze of the listed zone before it names the command. Review found it
/// naming a checkpoint by hand for every zone at its files, which the checkpoint refuses.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_with_the_server_stopped_binds_a_listed_zone() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    let rename = |from: &str, to: &str| {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("journal_highest", "journal_highest_gone");
    generation_of_files(&manager, "note", note(), 250);
    rename("journal_highest_gone", "journal_highest");
    drop(manager);

    let (manager, _live) = stopped_manager(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running).1, "the zone is listed");
    let frozen = manager
        .freeze(&example_test(), id("freeze-listed"), operator(), 280)
        .unwrap_err()
        .to_string();
    assert!(
        frozen.contains("`tadoru zone checkpoint example-test`"),
        "{frozen}"
    );
    let applied = made(Ok(stopped_checkpoint(&manager, 300).unwrap().checkpointed));
    let (marks, listed) = marks_at(&manager, applied.revision);
    assert!(!listed);
    assert_eq!(
        marks.expect("the checkpoint marks the zone").base.journal,
        header.id.octets()
    );
}

/// The checkpoint with the server stopped runs on a manager that the command line opened with
/// a live pointer of its own alone. It refuses one with no live pointer, and one that serves a
/// revision, as a server's does, and writes nothing.
#[test]
fn a_checkpoint_with_the_server_stopped_needs_a_live_pointer_that_serves_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let before = manager.generations.current().unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("serves a server"), "{error}");
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("no live pointer"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), before);
}

/// The checkpoint with the server stopped refuses, before any write, the states that a start
/// settles first: a staged command, which a revision before it would leave overtaken, a
/// running revision that does not verify, an edit in the config root that the projection would
/// write over, and a new journal that a writer left. After each refusal the recovery still
/// activates the staged command. Review found the command overtaking it.
#[test]
fn a_checkpoint_with_the_server_stopped_refuses_what_a_start_settles_first() {
    let refused = |prepare: &dyn Fn(&tempfile::TempDir), words: &str| {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        prepare(&dir);
        let state = tree(&dir.path().join("state"));
        let config = tree(&dir.path().join("config"));
        let rows = ledger(&dir);
        let (manager, live) = stopped_manager(&dir);
        let before = manager.generations.current().unwrap();
        let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
        assert!(error.contains(words), "{words}: {error}");
        assert_eq!(manager.generations.current().unwrap(), before, "{words}");
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED, "{words}");
        assert_eq!(tree(&dir.path().join("state")), state, "{words}");
        assert_eq!(tree(&dir.path().join("config")), config, "{words}");
        assert_eq!(ledger(&dir), rows, "{words}: the ledger");
        (dir, manager)
    };

    let (dir, manager) = refused(
        &|dir| {
            let (manager, _live) = stopped_manager(dir);
            super::super::CRASH_BEFORE
                .with(|crash| crash.set(Some(super::super::CrashBefore::Flip)));
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                manager.submit(
                    super::super::tests::command("staged", sized_note("staged", 10)),
                    250,
                )
            }));
            assert!(crashed.is_err(), "the crash came");
            super::super::CRASH_BEFORE.with(|crash| crash.set(None));
        },
        "a start settles it first. Start the server once, stop it, and run this again",
    );
    // The checkpoint by hand of a running server says no more than the reason: the way out
    // with the server stopped is not its way out.
    let online = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
        .unwrap_err()
        .to_string();
    assert!(online.contains("recovery has not settled it"), "{online}");
    assert!(!online.contains("Start the server once"), "{online}");
    let staged = manager.generations.current().unwrap();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager.recover(400).unwrap();
    assert_ne!(manager.generations.current().unwrap(), staged, "activated");

    refused(
        &|dir| {
            let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
            let revision = manager.generations.current().unwrap().unwrap();
            let file = manager
                .generations
                .directory(revision)
                .join("zones/example-test/zone.toml");
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("# changed in place\n");
            std::fs::write(&file, text).unwrap();
        },
        "zone.toml",
    );
    refused(
        &|dir| {
            let file = dir.path().join("config/zones/example-test/records.zone");
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("; an edit that the server has not taken\n");
            std::fs::write(&file, text).unwrap();
        },
        "holds an edit",
    );
    refused(
        &|dir| {
            let new = dir
                .path()
                .join("state")
                .join(crate::zones::DIR)
                .join("example-test")
                .join(format!("{FILE}.new"));
            std::fs::write(new, b"left by a writer").unwrap();
        },
        "updates.jnl.new",
    );
}

/// The checkpoint with the server stopped runs the preflight of this machine on the running
/// revision before the row of its command, so a machine that the revision does not fit gets a
/// refusal with nothing recorded. Review found the refusal after the row.
#[test]
fn a_checkpoint_with_the_server_stopped_runs_the_preflight_before_its_row() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let rows = ledger(&dir);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_preflight(Box::new(|_: &crate::Snapshot| {
            Err(crate::MachineRefusal::Bind(
                "no listener binds here".to_string(),
            ))
        }));
    let before = manager.generations.current().unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("no listener binds here"), "{error}");
    assert!(
        error.contains("does not pass the checks of this machine"),
        "{error}"
    );
    assert_eq!(manager.generations.current().unwrap(), before);
    assert_eq!(ledger(&dir), rows, "no row");
}

/// A zone whose own journal ends in a torn append, which the start cuts, is refused with that
/// reason by the checkpoint with the server stopped, and not as an update that did not settle.
/// Review found the serve turning its head unsettled.
#[test]
fn a_checkpoint_with_the_server_stopped_names_a_torn_append_of_its_zone() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(journal(&dir), &torn).unwrap();
    let (manager, _live) = stopped_manager(&dir);
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("ends in a torn append"), "{error}");
    assert!(!error.contains("did not settle"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), torn, "nothing cut");
}

/// The serve of the command line counts what the start counts: a zone whose journal is
/// missing and that the start serves at its files counts one whole master file, so the room
/// that a checkpoint of another zone keeps is the room after a start. The serve writes
/// nothing. Review found the zones at their files dropped.
#[test]
fn the_serve_with_the_server_stopped_counts_the_zones_that_the_start_serves_at_their_files() {
    let (dir, manager, _live) = serving();
    add_room_zone(&manager);
    manager.submit_update(other_command("o1", 1), 200).unwrap();
    made(manager.checkpoint(&other_test(), crate::command::tests::by_hand(), 210));
    manager
        .submit_update(command("u1", add("h1", 1)), 220)
        .unwrap();
    drop(manager);
    std::fs::remove_file(
        dir.path()
            .join("state")
            .join(crate::zones::DIR)
            .join("other-test")
            .join(FILE),
    )
    .unwrap();
    let caps = (1_000_000, 1_500_000);

    let (offline, live) = stopped_manager(&dir);
    offline.set_room_for_tests(caps.0, caps.1);
    let revision = offline.generations.current().unwrap().unwrap();
    let state = tree(&dir.path().join("state"));
    let rows = ledger(&dir);
    {
        let _applying = offline.hold_applying().unwrap();
        offline.serve_without_writes(&live, revision).unwrap();
    }
    assert_eq!(
        tree(&dir.path().join("state")),
        state,
        "the serve writes nothing"
    );
    assert_eq!(ledger(&dir), rows, "nor in the ledger");
    assert!(offline.at_files.lock().unwrap().contains_key(&other_test()));
    let room_offline = offline
        .checkpoint_room(&example_test(), &live.snapshot())
        .unwrap();
    drop(offline);

    let (online, live, _replayed) = restarted(&dir);
    online.set_room_for_tests(caps.0, caps.1);
    assert!(online.at_files.lock().unwrap().contains_key(&other_test()));
    let room_online = online
        .checkpoint_room(&example_test(), &live.snapshot())
        .unwrap();
    assert!(room_online < caps.0, "the zone at its files takes room");
    assert_eq!(room_offline, room_online);
}

/// A zone whose journal the next start repairs first, here a torn append that it cuts, counts
/// at its files in the serve of the command line, because that write can fail and stop the
/// zone. So the serve never counts more room than the start. It cuts nothing.
#[test]
fn the_serve_with_the_server_stopped_holds_back_a_zone_whose_journal_the_start_repairs() {
    let (dir, manager, _live) = serving();
    add_room_zone(&manager);
    manager.submit_update(other_command("o1", 1), 200).unwrap();
    manager
        .submit_update(command("u1", add("h1", 1)), 220)
        .unwrap();
    drop(manager);
    let other = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("other-test")
        .join(FILE);
    let whole = std::fs::read(&other).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(&other, &torn).unwrap();
    let caps = (1_000_000, 1_500_000);

    let (offline, live) = stopped_manager(&dir);
    offline.set_room_for_tests(caps.0, caps.1);
    let revision = offline.generations.current().unwrap().unwrap();
    {
        let _applying = offline.hold_applying().unwrap();
        offline.serve_without_writes(&live, revision).unwrap();
    }
    assert_eq!(
        std::fs::read(&other).unwrap(),
        torn,
        "the serve cuts nothing"
    );
    let reason = offline.at_files.lock().unwrap().get(&other_test()).cloned();
    assert!(
        reason
            .as_deref()
            .is_some_and(|reason| reason.contains("cuts a torn append")),
        "{reason:?}"
    );
    let room_offline = offline
        .checkpoint_room(&example_test(), &live.snapshot())
        .unwrap();
    drop(offline);

    let (online, live, _replayed) = restarted(&dir);
    online.set_room_for_tests(caps.0, caps.1);
    let room_online = online
        .checkpoint_room(&example_test(), &live.snapshot())
        .unwrap();
    assert!(room_offline < room_online, "{room_offline} {room_online}");
}

/// Whether zone `example-test` is due for a checkpoint.
fn due(manager: &ConfigManager) -> bool {
    manager
        .checkpoints
        .lock()
        .unwrap()
        .due
        .contains_key(&example_test())
}

/// The failed rows of checkpoints in the ledger.
fn failed_checkpoints(manager: &ConfigManager) -> usize {
    manager
        .control
        .revisions(None, 1_000)
        .unwrap()
        .iter()
        .filter(|row| row.state == CommandState::Failed && row.summary.starts_with("checkpoint"))
        .count()
}

/// The moment `seconds` past `t0`, for a tick that a test drives by hand.
fn at(t0: std::time::Instant, seconds: i64) -> std::time::Instant {
    t0 + std::time::Duration::from_secs(u64::try_from(seconds).unwrap())
}

/// The update `u<n>` of `h<n>.example.test`.
fn update_n(manager: &ConfigManager, n: usize, now: i64) {
    manager
        .submit_update(command(&format!("u{n}"), add(&format!("h{n}"), 1)), now)
        .unwrap();
}

/// The count of the gauge `dns_journal_transactions` follows the transactions past the base of
/// each zone, as the next start replays them: 0 with no journal, one for each update, 0 after a
/// checkpoint, which moves the base. A sample with nothing moved reads no journal, and a new
/// revision with the same file works out the base again and reads none either. A freeze
/// checkpoints the zone where an update sits past the base, so its own transaction is the one
/// past the new base, and a thaw is a base of its own. The values are written out, so a count
/// that goes wrong for every writer alike fails. A read settles at once here, so a sample a few
/// milliseconds after a write can keep it.
#[test]
fn the_gauge_counts_the_transactions_past_the_base() {
    use super::super::JournalCount::Count;
    let (_dir, manager, _live) = serving();
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let id = example_test();
    let count = || manager.journal_transactions().get(&id).copied();
    let reads = || super::super::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    assert_eq!(count(), Some(Count(0)), "no journal yet");
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    assert_eq!(count(), Some(Count(3)));
    let before = reads();
    assert_eq!(count(), Some(Count(3)), "a sample with nothing moved");
    assert_eq!(reads(), before, "an idle sample reads no journal");
    manager
        .checkpoint(&id, crate::command::tests::by_hand(), 300)
        .unwrap();
    assert_eq!(count(), Some(Count(0)), "a checkpoint moves the base");
    assert_eq!(
        reads(),
        before,
        "a new revision reads no journal that did not move"
    );
    update_n(&manager, 9, 310);
    assert_eq!(count(), Some(Count(1)));
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-count"),
            operator(),
            320,
        )
        .unwrap();
    assert_eq!(count(), Some(Count(1)), "the freeze after its checkpoint");
    manager
        .thaw(
            &id,
            super::super::tests::id("thaw-count"),
            operator(),
            330,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert_eq!(count(), Some(Count(0)), "a thaw is a base");
}

/// What the gauge cannot count is unknown, and not 0: a journal that does not read, one damaged
/// before its end, one of another zone, and a journal missing where the ledger knows of one. A
/// short last frame, a torn append, counts the whole transactions before it. A journal reached
/// through a link is read through the link, so its count moves with an update. A zone that a
/// revision deletes has no count.
#[test]
fn the_gauge_says_what_it_cannot_count() {
    use super::super::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.journal_transactions().get(&id).copied();
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    assert_eq!(count(), Some(Count(3)));

    // Damage before the end, written in place at the same length. The journal changed a moment
    // ago, so the gauge reads it again whatever its times.
    let mut damaged = whole.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    assert!(matches!(
        zone::journal::read(&damaged).unwrap().end,
        zone::journal::End::Damaged { .. }
    ));
    std::fs::write(&path, &damaged).unwrap();
    assert_eq!(count(), Some(Unknown), "a journal damaged before its end");
    // A torn append: the last frame short by one octet.
    std::fs::write(&path, &whole[..whole.len() - 1]).unwrap();
    assert_eq!(count(), Some(Count(2)), "a torn append");
    // A whole journal whose header names another zone: a start stops the zone.
    let (mut header, at) = zone::journal::Header::read(&whole).unwrap();
    header.zone = zone::ZoneId::new("other-test").unwrap();
    let mut other = Vec::new();
    header.write(&mut other);
    other.extend_from_slice(&whole[at..]);
    assert_eq!(
        zone::journal::read(&other).unwrap().end,
        zone::journal::End::Whole
    );
    std::fs::write(&path, &other).unwrap();
    assert_eq!(count(), Some(Unknown), "a journal of another zone");
    std::fs::write(&path, b"not a journal").unwrap();
    assert_eq!(count(), Some(Unknown), "a journal that does not read");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        count(),
        Some(Unknown),
        "a journal that the ledger knows, missing"
    );

    // Through a link: the count moves with an update that appends through it.
    let aside = dir.path().join("aside.jnl");
    std::fs::write(&aside, &whole).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert_eq!(count(), Some(Count(3)));
    update_n(&manager, 7, 260);
    assert_eq!(count(), Some(Count(4)), "an update through the link");

    let file = |name: &str| zone_file("example-test", name);
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
            Payload::DeleteFile {
                path: file("records.zone"),
            },
        ]),
        300,
    );
    assert_eq!(count(), None, "a zone that the revision deletes");
}

/// A journal whose inode changed less than `GAUGE_SETTLE` before a read is read again at the
/// next sample, whatever its key. Two writes in one tick of the clock of the file system leave
/// the same times, so a write over the journal at its length can keep its key. Once a read
/// settles, a sample with nothing moved reads nothing. A test of the first half found a count
/// kept over such a write, once in three runs.
#[test]
fn the_gauge_reads_a_journal_that_changed_a_moment_ago_again() {
    use super::super::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.journal_transactions().get(&id).copied();
    let reads = || super::super::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    update_n(&manager, 0, 200);
    let before = reads();
    assert_eq!(count(), Some(Count(1)));
    assert_eq!(count(), Some(Count(1)));
    assert_eq!(
        reads() - before,
        2,
        "a journal written a moment ago is read at each sample"
    );
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    let mut damaged = whole.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    std::fs::write(&path, &damaged).unwrap();
    assert_eq!(
        count(),
        Some(Unknown),
        "a write over the journal at its length"
    );
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let before = reads();
    assert_eq!(count(), Some(Unknown));
    assert_eq!(count(), Some(Unknown));
    assert_eq!(reads() - before, 1, "a read that settled is kept");
    // A write at the same length in a later tick: only the times of the file tell it apart.
    std::fs::write(&path, &whole).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
        .unwrap();
    assert_eq!(count(), Some(Count(1)), "a write in a later tick");
}

/// A journal missing where the record of the running revision marks it is unknown, and not 0,
/// where the ledger holds no row of it in place either.
#[cfg(debug_assertions)]
#[test]
fn the_gauge_does_not_count_a_marked_journal_that_is_missing() {
    use super::super::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.journal_transactions().get(&id).copied();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 201);
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(
        marks_at(&manager, running).0.is_some(),
        "the record marks the zone"
    );
    assert_eq!(count(), Some(Count(2)));
    std::fs::remove_file(journal(&dir)).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute_batch("UPDATE journals SET in_place = 0")
        .unwrap();
    assert_eq!(count(), Some(Unknown), "a marked journal, missing");
}

/// A manager that serves `example.test`, with a preflight that fails while `fail` is set.
fn failing() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (dir, manager, live) = serving();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failing = Arc::clone(&fail);
    let manager = manager.with_preflight(Box::new(move |_: &crate::Snapshot| {
        if failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::MachineRefusal::Bind(
                "a preflight that fails".to_string(),
            ));
        }
        Ok(())
    }));
    (dir, manager, live, fail)
}

/// The checkpoint triggers, with the limits of the manager made small. Past the
/// limit of transactions after the base, an update makes its zone due, and the next tick
/// checkpoints it once. A start that finds a zone past its limit makes it due too. After the
/// checkpoint, the zone is due again only past the limit once more. A deleted journal of a
/// checkpointed zone comes back on its own: the files hold every transaction that the ledger
/// knows, so the zone serves them and the next update makes a new journal.
#[test]
fn a_zone_past_its_limit_of_transactions_is_checkpointed_once() {
    let t0 = std::time::Instant::now();
    let (dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(3, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "three stand");
    update_n(&manager, 3, 200);
    assert!(due(&manager));
    // Not run here: a restart finds the zone due by itself.
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        manager.set_checkpoint_limits_for_tests(3, u64::MAX)
    });
    let ran = manager.run_one_due_checkpoint(300, at(t0, 300), false);
    assert!(
        matches!(&ran, Some((zone, Ok(_))) if *zone == example_test()),
        "{ran:?}"
    );
    assert!(
        manager
            .run_one_due_checkpoint(310, at(t0, 310), false)
            .is_none()
    );
    assert!(serves(&live, "h3"));
    for n in 4..7 {
        update_n(&manager, n, 320);
    }
    assert!(!due(&manager), "three past the checkpoint stand");
    update_n(&manager, 7, 320);
    assert!(due(&manager));
    assert!(matches!(
        manager.run_one_due_checkpoint(330, at(t0, 330), false),
        Some((_, Ok(_)))
    ));

    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && serves(&live, "h0"));
    manager
        .submit_update(command("again", add("z", 9)), 400)
        .unwrap();
    assert!(serves(&live, "z"));
}

/// Past the limit of bytes after the base, an update makes its zone due, whatever the count.
/// Updates after a real checkpoint count from its base, so a deleted journal with two of them
/// is lost past the checkpoint, and a remake counts the two as gone.
#[test]
fn a_zone_past_its_limit_of_bytes_is_due_and_counts_from_its_checkpoint() {
    let t0 = std::time::Instant::now();
    // The bytes of one frame of these updates, from a zone of its own.
    let frame = {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (_, header) = Header::read(&bytes).unwrap();
        u64::try_from(bytes.len() - header).unwrap()
    };
    // One frame and a half: the second frame of the same size passes it.
    let (dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(u64::MAX, frame + frame / 2);
    update_n(&manager, 0, 200);
    assert!(!due(&manager), "one frame stands");
    update_n(&manager, 1, 210);
    assert!(due(&manager));
    assert!(
        manager
            .run_one_due_checkpoint(250, at(t0, 250), false)
            .is_some()
    );
    update_n(&manager, 2, 260);
    assert!(!due(&manager), "one past the checkpoint stands");
    update_n(&manager, 3, 270);
    assert!(due(&manager));
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "the journal is lost past the checkpoint"
    );
    let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake is decided");
    };
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
}

/// Past the limit of the replay work, the sizes of the zone after each transaction past its
/// base summed, an update makes its zone due, though it passes no other limit. A start that
/// finds such a zone makes it due too, and the tick checkpoints it.
#[test]
fn a_zone_past_its_limit_of_replay_is_due() {
    let (dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    // Each update adds one record to the three of the zone, so six of them make a work of
    // 4 + 5 + 6 + 7 + 8 + 9.
    for n in 0..6 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "a work of 39 stands");
    update_n(&manager, 6, 200);
    assert!(due(&manager), "49 passes");
    drop(manager);
    let (manager, _live, _replayed) =
        restarted_with(&dir, |manager| manager.set_checkpoint_replay_for_tests(40));
    assert!(due(&manager), "at the start");
    quiet_ran(
        &manager,
        manager.run_one_due_checkpoint(300, std::time::Instant::now(), false),
    );
}

/// A due zone whose replay work passes twice its limit gives way no longer to waiting updates.
#[test]
fn a_zone_past_twice_its_limit_of_replay_gives_way_no_longer() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    assert!(
        manager
            .run_one_due_checkpoint(300, at(t0, 60), true)
            .is_none(),
        "a work of 49 gives way"
    );
    for n in 7..10 {
        update_n(&manager, n, 200);
    }
    quiet_ran(
        &manager,
        manager.run_one_due_checkpoint(310, at(t0, 70), true),
    );
}

/// While updates wait, a tick passes over an older due zone that gives way, and checkpoints a
/// newer one whose replay work passes twice its limit.
#[test]
fn a_pressing_zone_behind_one_that_gives_way_is_checkpointed() {
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `example-test` is due first, with a work of 49, which gives way.
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    assert!(due(&manager));
    std::thread::sleep(std::time::Duration::from_millis(5));
    // `other-test` is due after it, with a work of 4 + 5 + ... + 13, past twice 40.
    let other = zone::ZoneId::new("other-test").unwrap();
    for last in 1..=10 {
        let mut change = command(&format!("o{last}"), other_update(last));
        if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
            *zone = other.clone();
        }
        change.origin = ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        };
        manager.submit_update(change, 200).unwrap();
    }
    let ran = manager.run_one_due_checkpoint(300, std::time::Instant::now(), true);
    assert!(
        matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == other),
        "{ran:?}"
    );
    assert!(due(&manager), "the older one still gives way");
}

/// A failed checkpoint of a large zone is tried again after fewer transactions: the limit of
/// the replay over the records of the zone.
#[test]
fn a_failed_large_zone_is_tried_again_after_fewer_transactions() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    manager.set_checkpoint_replay_for_tests(40);
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        manager.run_one_due_checkpoint(300, at(t0, 60), false),
        Some((_, Err(_)))
    ));
    assert_eq!(
        manager.checkpoints.lock().unwrap().failed[&example_test()].step,
        4,
        "40 over 10 records"
    );
    for n in 7..10 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "three past the place that failed");
    update_n(&manager, 10, 200);
    assert!(due(&manager), "the fourth");
}

/// An update carries the size of its zone to the next, so the records of the zone are counted
/// one by one once, for the first update.
#[test]
fn an_update_counts_the_records_of_its_zone_once() {
    let (_dir, manager, _live) = serving();
    super::super::checkpoint::RECORD_COUNTS.with(|counts| counts.set(0));
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert_eq!(
        super::super::checkpoint::RECORD_COUNTS.with(std::cell::Cell::get),
        1
    );
}

/// A due zone gives way to waiting updates, until it has waited the bound: then it runs while
/// they wait. Two due zones run one a tick, the one due longest first.
#[test]
fn a_tick_runs_one_due_zone_and_gives_way_to_updates_for_a_bound() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(1, u64::MAX);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `other-test` sorts after `example-test`, and is due first.
    let other = zone::ZoneId::new("other-test").unwrap();
    for (n, last) in [(0, 1), (1, 2)] {
        let mut change = command(&format!("o{n}"), other_update(last));
        if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
            *zone = other.clone();
        }
        change.origin = ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        };
        manager.submit_update(change, 200).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    update_n(&manager, 0, 210);
    update_n(&manager, 1, 210);
    assert_eq!(manager.checkpoints.lock().unwrap().due.len(), 2);
    assert!(
        manager
            .run_one_due_checkpoint(300, at(t0, 300), true)
            .is_none(),
        "updates wait"
    );
    let first = manager.run_one_due_checkpoint(
        200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap(),
        at(t0, 200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap()),
        true,
    );
    assert!(
        matches!(&first, Some((zone, Ok(_))) if *zone == other),
        "{first:?}"
    );
    assert_eq!(
        manager.checkpoints.lock().unwrap().due.len(),
        1,
        "one a tick"
    );
    let second = manager.run_one_due_checkpoint(900, at(t0, 900), false);
    assert!(
        matches!(&second, Some((zone, Ok(_))) if *zone == example_test()),
        "{second:?}"
    );
}

/// A tick reads the zone again under the lock, just before the checkpoint. A zone that a
/// generation listed since it was noted, with no anchor, loses its entries, takes no
/// checkpoint and stays listed. So does such a zone whose failed entry a new revision brought
/// back. A zone no longer past a limit loses its entry, and the tick does nothing.
#[test]
fn a_tick_reads_the_zone_again_before_its_checkpoint() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let t0 = std::time::Instant::now();
    let revisions = |manager: &ConfigManager| manager.control.revisions(None, 1_000).unwrap().len();
    let entries = |manager: &ConfigManager| {
        let checkpoints = manager.checkpoints.lock().unwrap();
        checkpoints.due.len() + checkpoints.failed.len()
    };
    // Due, then listed.
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert!(due(&manager));
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    let before = revisions(&manager);
    assert!(
        manager
            .run_one_due_checkpoint(300, at(t0, 300), false)
            .is_none()
    );
    assert_eq!(revisions(&manager), before, "no checkpoint");
    assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
    assert_eq!(entries(&manager), 0);

    // Failed, then listed by a new revision.
    let (_dir, manager, _live, fail) = failing();
    manager.set_checkpoint_limits_for_tests(2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        manager.run_one_due_checkpoint(200, at(t0, 200), false),
        Some((_, Err(_)))
    ));
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    with_records(&manager, "host IN A 192.0.2.80\n");
    let before = revisions(&manager);
    assert!(
        manager
            .run_one_due_checkpoint(260, at(t0, 260), false)
            .is_none()
    );
    assert_eq!(
        revisions(&manager),
        before,
        "no checkpoint and no failed row"
    );
    assert_eq!(running_record(&manager).1, ["example-test"]);
    assert_eq!(entries(&manager), 0);

    // Noted below the limits, as an update that waited behind a checkpoint notes it.
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager.note_due_for_tests(&example_test());
    assert!(
        manager
            .run_one_due_checkpoint(300, at(t0, 300), false)
            .is_none()
    );
    assert_eq!(entries(&manager), 0, "the stale entry is gone");
}

/// A due zone that this process stops fails at the next tick, which reads the running
/// revision before any check. The tick a minute later does not try it again.
#[test]
fn a_stopped_zone_fails_once_and_waits() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    assert!(matches!(
        manager.run_one_due_checkpoint(300, at(t0, 300), false),
        Some((_, Err(_)))
    ));
    let failed = manager.checkpoints.lock().unwrap().failed[&example_test()];
    assert_eq!(failed.revision, manager.generations.current().unwrap());
    assert!(
        manager
            .run_one_due_checkpoint(360, at(t0, 360), false)
            .is_none()
    );
}

/// A checkpoint that panics in its tick leaves its zone due.
#[test]
fn a_tick_that_panics_leaves_its_zone_due() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let manager = manager.with_commit(Box::new(move |_: &crate::Snapshot| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a commit hook that panics once");
        }
    }));
    manager.set_checkpoint_limits_for_tests(2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let ticked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.run_one_due_checkpoint(300, at(t0, 300), false)
    }));
    assert!(ticked.is_err());
    assert!(due(&manager), "the zone is due again");
}

/// The update of `a.other.test`, A 192.0.2.`last`.
fn other_update(last: u8) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x05other\x04test\x00");
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(b"\x01a\x05other\x04test\x00");
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    Update::parse(&bytes).unwrap().into_owned()
}

/// A checkpoint that keeps failing is tried again only after its interval, with no update, or
/// under another revision, and its updates add one try for each hundred of them.
#[test]
fn a_failed_checkpoint_is_tried_again_after_its_interval_a_revision_or_a_hundred_updates() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    manager.set_checkpoint_limits_for_tests(3, u64::MAX);
    let set = |on: bool| fail.store(on, std::sync::atomic::Ordering::SeqCst);
    for n in 0..4 {
        update_n(&manager, n, 200);
    }
    set(true);
    assert!(matches!(
        manager.run_one_due_checkpoint(200, at(t0, 200), false),
        Some((_, Err(_)))
    ));
    assert_eq!(failed_checkpoints(&manager), 1);
    assert!(
        manager
            .run_one_due_checkpoint(260, at(t0, 260), false)
            .is_none(),
        "no try within the interval"
    );
    // The interval, with no update.
    let later = 200 + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    assert!(
        manager
            .run_one_due_checkpoint(later, at(t0, later), false)
            .is_some()
    );
    assert_eq!(failed_checkpoints(&manager), 2);
    // Another running revision.
    set(false);
    generation(&manager, "note", note(), later + 10);
    set(true);
    assert!(
        manager
            .run_one_due_checkpoint(later + 20, at(t0, later + 20), false)
            .is_some()
    );
    assert_eq!(failed_checkpoints(&manager), 3);
    // A hundred updates past the place that failed, and not one fewer.
    let then = later + 30;
    for n in 4..(4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1) {
        update_n(&manager, n, then);
        manager.run_one_due_checkpoint(then, at(t0, then), false);
    }
    assert_eq!(
        failed_checkpoints(&manager),
        3,
        "ninety-nine updates add no try"
    );
    update_n(
        &manager,
        4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1,
        then,
    );
    manager.run_one_due_checkpoint(then, at(t0, then), false);
    assert_eq!(failed_checkpoints(&manager), 4, "the hundredth adds one");
}

/// Another journal at the place of a failed checkpoint counts as grown, and a zone that a
/// generation deletes is no longer due and no longer failed.
#[test]
fn another_journal_retries_at_once_and_a_deleted_zone_is_no_longer_due() {
    let (_dir, manager, _live) = serving();
    let place = |journal: u8, sequence: u64| state::JournalPlace {
        journal: [journal; 16],
        sequence,
    };
    manager.checkpoints.lock().unwrap().failed.insert(
        example_test(),
        super::super::checkpoint::Failed {
            place: place(1, 50),
            at: std::time::Instant::now(),
            revision: manager.generations.current().unwrap(),
            step: CHECKPOINT_RETRY_TRANSACTIONS,
        },
    );
    manager.note_due(&example_test(), place(1, 60), std::time::Instant::now());
    assert!(
        !due(&manager),
        "the same journal, not grown, the same revision"
    );
    manager.note_due(&example_test(), place(2, 1), std::time::Instant::now());
    assert!(due(&manager), "another journal counts as grown");

    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        300,
    );
    let checkpoints = manager.checkpoints.lock().unwrap();
    assert!(checkpoints.due.is_empty() && checkpoints.failed.is_empty());
}

/// The replays and the builds of the checkpoints of this thread, from zero.
fn checkpoint_counts_from_zero() {
    super::super::checkpoint::CHECKPOINT_REPLAYS.with(|replays| replays.set(0));
    super::super::checkpoint::CHECKPOINT_BUILDS.with(|builds| builds.set(0));
}

/// The replays of the checkpoints of this thread since [`checkpoint_counts_from_zero`].
fn checkpoint_replays() -> usize {
    super::super::checkpoint::CHECKPOINT_REPLAYS.with(std::cell::Cell::get)
}

/// Delete the journal of `dir`, start again, and say whether the zone serves `labels`. The
/// files of a checkpoint hold every transaction that the ledger knows, so the zone serves them
/// with no journal.
fn files_serve(dir: &tempfile::TempDir, labels: &[&str]) -> bool {
    std::fs::remove_file(journal(dir)).unwrap();
    let (_manager, live, replayed) = restarted(dir);
    replayed.stopped.is_empty() && labels.iter().all(|label| serves(&live, label))
}

/// A checkpoint whose head proves the zone served takes that zone, with no replay of its
/// journal, and its file holds the updates.
#[test]
fn a_checkpoint_at_the_head_takes_the_zone_served() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "no replay");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A head of an earlier revision proves nothing of the zone served: a generation checked
/// against its files alone serves the zone without its updates. The checkpoint replays the
/// journal, and its file holds the updates.
#[test]
fn a_checkpoint_under_a_head_of_an_earlier_revision_replays() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    generation_of_files(&manager, "note", note(), 210);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 1);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A head whose digest is not the digest of the journal proves nothing: the checkpoint does not
/// take the zone served, and replays the journal. Its reading then finds the journal unlike
/// what this process wrote, so the checkpoint is refused, stops the zone, and no file takes the
/// octets of that journal. The first build wrote them into `records.zone`. The words say that
/// this process stops the zone until a start reads the journal again, and never what the next
/// start does. With the journal kept, a start reads it by its own rules, and serves both
/// updates.
#[test]
fn a_head_whose_history_differs_is_not_taken() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("the updates leave a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [9; 32],
            revision,
            header_base,
        },
    );
    checkpoint_counts_from_zero();
    let refused = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 250)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains(
            "zone example-test takes no checkpoint: this process stops it for its journal \
             until a start of the server reads the journal again: the journal differs from \
             what this process wrote: the file holds another history up to transaction 2"
        ),
        "{refused}"
    );
    assert!(!refused.contains("next start"), "{refused}");
    assert_eq!(checkpoint_replays(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "h0") && serves(&live, "h1"));
}

/// Give the head `At` of `example-test` another history than its journal holds, at the same
/// place, as a journal that another process wrote again leaves it.
fn with_another_history(manager: &ConfigManager) {
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [9; 32],
            revision,
            header_base,
        },
    );
}

/// The words that a refusal of a checkpoint, a freeze or a thaw gives where its reading finds
/// the journal unlike what this process wrote, up to transaction `last`.
fn differs_words(last: u64) -> String {
    format!(
        "this process stops it for its journal until a start of the server reads the journal \
         again: the journal differs from what this process wrote: the file holds another \
         history up to transaction {last}"
    )
}

/// A freeze reads the journal of its zone before it appends. Where that reading finds the
/// journal unlike what this process wrote, the freeze is refused with true words, and it stops
/// the zone. Review found no test of the freeze.
#[test]
fn a_freeze_of_a_zone_whose_journal_differs_stops_it() {
    let (_dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    with_another_history(&manager);
    let refused = manager
        .freeze(
            &example_test(),
            tadoru_core::CommandId::new("f1").unwrap(),
            crate::command::tests::by_hand(),
            250,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains(&differs_words(2)), "{refused}");
    assert!(!refused.contains("next start"), "{refused}");
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// A thaw reads the journal of its frozen zone before it appends. Where that reading finds the
/// journal unlike what this process wrote, the thaw is refused with true words, and it stops
/// the zone. Review found no test of the thaw.
#[test]
fn a_thaw_of_a_zone_whose_journal_differs_stops_it() {
    let (_dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager.freeze(
            &example_test(),
            tadoru_core::CommandId::new("f1").unwrap(),
            crate::command::tests::by_hand(),
            210,
        ),
        Ok(super::super::freeze::Freeze::Made(_))
    ));
    with_another_history(&manager);
    let refused = manager
        .thaw(
            &example_test(),
            tadoru_core::CommandId::new("t1").unwrap(),
            crate::command::tests::by_hand(),
            250,
            super::super::thaw::ThawSerial::AsWritten,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains(&differs_words(2)), "{refused}");
    assert!(!refused.contains("next start"), "{refused}");
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// A checkpoint builds its files once: the staging of its command takes the build that it
/// checked.
#[test]
fn a_checkpoint_builds_its_files_once() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(
        super::super::checkpoint::CHECKPOINT_BUILDS.with(std::cell::Cell::get),
        1
    );
}

/// A checkpoint whose staging panics before it takes the build leaves no build behind for a
/// later command.
#[test]
fn a_checkpoint_that_panics_keeps_no_build() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    super::super::checkpoint::PANIC_BEFORE_STAGING.with(|panic| panic.set(true));
    let checkpointed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250)
    }));
    assert!(checkpointed.is_err());
    assert!(manager.checkpoints.lock().unwrap().prepared.is_none());
}

/// The checkpoint of a tick takes the zone served too.
#[test]
fn a_checkpoint_of_a_tick_takes_the_zone_served() {
    let (dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    checkpoint_counts_from_zero();
    let ran = manager.run_one_due_checkpoint(300, std::time::Instant::now(), false);
    assert!(
        matches!(&ran, Some((_, Ok(super::super::Checkpointed::Made(_))))),
        "{ran:?}"
    );
    assert_eq!(checkpoint_replays(), 0);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A generation whose check replays the zone moves its head to the new revision, and a start
/// does the same, so a checkpoint after either takes the zone served.
#[test]
fn a_head_from_a_generation_or_a_start_is_taken() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    generation(&manager, "note", note(), 210);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "after a generation");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));

    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "after a start");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A live snapshot of another revision than the one running proves nothing of the zone it
/// serves, though the head of the zone is at the running revision.
#[test]
fn a_live_snapshot_of_another_revision_is_not_taken() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let mut other = (*live.snapshot()).clone();
    other.revision += 100;
    live.publish(other);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 1);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// The serial of `example-test` after the last transaction of its journal in `dir`.
fn last_serial(dir: &tempfile::TempDir) -> u32 {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    reading.transactions.last().unwrap().0.serial_after.value()
}

/// Append `transactions` to the journal of `example-test` in `dir`, and record the last of them
/// in the ledger of `manager`, as the command that appends a freeze records it.
#[cfg(debug_assertions)]
fn append_marks(dir: &tempfile::TempDir, manager: &ConfigManager, transactions: &[Transaction]) {
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut opened, reading) = Journal::open(&zones, &example_test()).unwrap();
    for transaction in transactions {
        opened.append(transaction).unwrap();
    }
    let last = transactions.last().unwrap().sequence;
    manager
        .control
        .lock_for_tests()
        .execute(
            &format!(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {last})
                 ON CONFLICT (journal) DO UPDATE SET sequence = {last}"
            ),
            [reading.header.id.octets().as_slice()],
        )
        .unwrap();
}

/// Move the head `At` of `example-test` to the end of its journal as the file holds it, as a
/// writer of this process does after its append, for a test whose frames [`append_marks`]
/// wrote. A head left behind them reads as a journal that another process changed.
fn head_to_the_file(dir: &tempfile::TempDir, manager: &ConfigManager) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let Some(Head::At { revision, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    let (last, _) = reading.transactions.last().unwrap();
    manager.set_head(
        &example_test(),
        Head::At {
            place: JournalPlace {
                journal: reading.header.id.octets(),
                sequence: last.sequence,
            },
            history: history_of(
                &zone::journal::outline(&std::fs::read(journal(dir)).unwrap()).unwrap(),
            ),
            revision,
            header_base: reading.header.base,
        },
    );
}

/// The freeze at sequence 2 of `example-test`, after one update at `serial`.
fn freeze_at(serial: u32) -> zone::journal::Frozen {
    zone::journal::Frozen {
        sequence: 2,
        serial: Serial::new(serial),
        since: 1_791_374_400,
    }
}

/// The zone `example-test` as `live` serves it.
fn example_served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone()
}

/// A manager whose `example-test` took one update and then a freeze, started again over it.
#[cfg(debug_assertions)]
fn frozen_start() -> (tempfile::TempDir, ConfigManager, Arc<Live>, Replayed, u32) {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    (dir, manager, live, replayed, serial)
}

/// The marks of a generation that thaws the frozen zone of [`frozen_start`], with its thaw at
/// `time`, and the thaw. The journal ends in the freeze, so it does not hold the thaw yet.
fn thawing(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
    time: u64,
) -> (crate::generation::Marks, crate::generation::ThawRecord) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let (freeze, _) = reading.transactions.last().unwrap();
    let thaw = crate::generation::ThawRecord {
        zone: "example-test".into(),
        sequence: freeze.sequence + 1,
        serial_before: freeze.serial_after,
        serial_after: freeze.serial_after.plus(1),
        time,
        command: [7; 16],
        bumped_from: None,
    };
    let mark = thaw.mark(reading.header.id.octets()).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let mut marks = marks_of(manager, revision);
    marks.unmarked.retain(|zone| zone != "example-test");
    marks.zones.retain(|marks| marks.zone != "example-test");
    marks.zones.push(crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark,
        head: mark,
    });
    marks.thaws.push(thaw.clone());
    (marks, thaw)
}

/// The journal of `example-test` read for `marks`, as `reader` reads it.
fn read_for(
    manager: &ConfigManager,
    marks: &crate::generation::Marks,
    reader: ReadFor,
) -> Result<OneReplay, Stop> {
    let revision = manager.generations.current().unwrap().unwrap();
    let snapshot = super::super::tests::served_of(manager, revision);
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let zones = manager.roots.state.path.join(crate::zones::DIR);
    manager.replay_one(
        &zones,
        &served,
        ZoneRecord::in_marks(marks, &example_test()),
        revision,
        reader,
    )
}

/// A thaw that a generation commits and the journal does not hold yet reads, for the check of
/// that generation, as the zone thawed at its files, with nothing replayed. The start appends
/// the thaw before it reads, so a start that still finds it missing stops the zone and says
/// why.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_does_not_hold_yet_reads_thawed() {
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (marks, _thaw) = thawing(&dir, &manager, 1_791_400_000);
    let one = read_for(&manager, &marks, ReadFor::Generation).expect("read thawed");
    assert!(one.frozen.is_none(), "thawed");
    assert!(one.replayed.is_none() && one.at_files.is_none() && one.count == 0);
    let Err(Stop::Journal(reason)) = read_for(&manager, &marks, ReadFor::Start) else {
        panic!("the start stops the zone");
    };
    assert!(reason.contains("the thaw of its generation"), "{reason}");

    // The check of the generation serves it thawed, and keeps no freeze of it.
    let revision = manager.generations.current().unwrap().unwrap();
    let (snapshot, out) = manager
        .replay_for_generation(
            manager.snapshot_of(revision).unwrap(),
            &marks,
            &|_| true,
            super::super::Run::Save,
        )
        .unwrap();
    assert!(out.frozen.is_empty() && out.stopped.is_empty());
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap();
    assert!(served.frozen().is_none() && served.stopped().is_none());
}

/// A thaw that the journal holds reads by the marks, thawed, for the check and the start alike.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_holds_reads_by_its_marks() {
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
    append_marks(&dir, &manager, &[thaw.transaction()]);
    for reader in [ReadFor::Generation, ReadFor::Start] {
        let one = read_for(&manager, &marks, reader).expect("read thawed");
        assert!(one.frozen.is_none() && one.count == 0);
    }
}

/// A thaw that the journal does not hold is read thawed only where everything says it is the
/// next transaction of the journal. Otherwise the zone stops, as for any mark that the journal
/// does not hold, or a journal that lost it: a mark of another thaw, a thaw from another serial or past the next
/// sequence, a journal whose last transaction is no freeze, and a journal that the ledger
/// knows to go further.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_does_not_match_stops_the_zone() {
    let stops = |manager: &ConfigManager, marks: &crate::generation::Marks, case: &str| {
        let reading = read_for(manager, marks, ReadFor::Generation);
        assert!(
            matches!(&reading, Err(Stop::Journal(_))),
            "{case}: {:?}",
            reading.as_ref().err()
        );
    };
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (mut marks, _) = thawing(&dir, &manager, 1_791_400_000);
    marks.thaws[0].time += 1;
    stops(&manager, &marks, "another time than its mark");

    let (mut marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
    let mark = |thaw: &crate::generation::ThawRecord| {
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        thaw.mark(reading.header.id.octets()).unwrap()
    };
    let set = |marks: &mut crate::generation::Marks, thaw: crate::generation::ThawRecord| {
        let at = mark(&thaw);
        marks.zones.last_mut().unwrap().base = at;
        marks.zones.last_mut().unwrap().head = at;
        marks.thaws[0] = thaw;
    };
    set(
        &mut marks,
        crate::generation::ThawRecord {
            serial_before: thaw.serial_before.plus(1),
            ..thaw.clone()
        },
    );
    stops(&manager, &marks, "another serial");
    set(
        &mut marks,
        crate::generation::ThawRecord {
            sequence: thaw.sequence + 1,
            ..thaw.clone()
        },
    );
    stops(&manager, &marks, "past the next sequence");

    // The ledger knows the journal past its freeze.
    let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    manager
        .control
        .record_highest(state::JournalPlace {
            journal: reading.header.id.octets(),
            sequence: thaw.sequence,
        })
        .unwrap();
    stops(&manager, &marks, "the ledger knows more");

    // A journal whose last transaction is a change, not the freeze.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
    stops(&manager, &marks, "no freeze");
}

/// A journal that ends in a freeze starts its zone frozen, with the serial and the time of
/// the freeze, and the zone answers as before.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_ends_in_a_freeze_starts_its_zone_frozen() {
    let (_dir, manager, live, replayed, serial) = frozen_start();
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    assert!(serves(&live, "h0"), "a frozen zone answers as before");
    assert_eq!(
        manager.frozen.lock().unwrap().get(&example_test()),
        Some(&freeze_at(serial))
    );
}

/// A change after a freeze is an order that no writer makes. The check of a generation stops
/// the zone, and so does the start, and the zone is not frozen.
#[cfg(debug_assertions)]
#[test]
fn a_change_after_a_freeze_stops_the_zone() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    let record = dns_proto::Record::new(
        dns_proto::Name::from_text("late.example.test").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 9].into()),
    );
    let change = Transaction {
        kind: Kind::Change,
        sequence: 3,
        serial_before: Serial::new(serial),
        serial_after: Serial::new(serial + 1),
        time: 1_791_374_500,
        command: [7; 16],
        removed: Vec::new(),
        added: vec![zone::journal::Added {
            record,
            refreshed: None,
            how: zone::journal::Addition::New,
        }],
        noted: Vec::new(),
    };
    append_marks(
        &dir,
        &manager,
        &[
            Transaction::freeze(2, Serial::new(serial), 1_791_374_400, [6; 16]),
            change,
        ],
    );
    generation(&manager, "note", note(), 210);
    let stopped = example_served(&live);
    assert!(
        stopped
            .stopped()
            .is_some_and(|reason| reason.contains("out of order")),
        "{:?}",
        stopped.stopped()
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(id, reason)| *id == example_test() && reason.contains("out of order")),
        "{:?}",
        replayed.stopped
    );
    assert!(replayed.frozen.is_empty());
    assert_eq!(example_served(&live).frozen(), None);
}

/// A record turned off in the journal of a zone is off where the zone is served: after the
/// check of a generation, after a start, and in the `records.zone` that a checkpoint writes,
/// as an `;off` line. A record turned on again is served, and its line is a record again.
#[cfg(debug_assertions)]
#[test]
fn a_record_turned_off_in_the_journal_is_off_after_the_checkpoint() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let owner = dns_proto::Name::from_text("h0.example.test").unwrap();
    let served = example_served(&live);
    let h0 = served
        .holds()
        .find(|record| record.name == owner)
        .unwrap()
        .clone();
    let turn = |zone: &zone::Zone, sequence: u64, turning_off: bool| {
        let before = zone
            .holds()
            .find(|record| record.record_type() == dns_proto::RecordType::SOA)
            .unwrap()
            .clone();
        let mut after = before.clone();
        if let dns_proto::RData::Soa(soa) = &mut after.rdata {
            soa.serial = soa.serial.plus(1);
        }
        let serial = zone.soa().serial;
        let change = match turning_off {
            true => {
                let mut change = zone::Change::default();
                change.removed = vec![before, h0.clone()];
                change.added = vec![after];
                change.off_added = vec![h0.clone()];
                change
            }
            false => {
                let mut change = zone::Change::default();
                change.removed = vec![before];
                change.added = vec![after, h0.clone()];
                change.off_removed = vec![h0.clone()];
                change
            }
        };
        Transaction::change(
            sequence,
            (serial, serial.plus(1)),
            1_791_374_500,
            [8; 16],
            &change,
        )
        .unwrap()
    };
    append_marks(&dir, &manager, &[turn(&served, 2, true)]);
    head_to_the_file(&dir, &manager);
    generation(&manager, "note", note(), 210);
    let off = example_served(&live);
    assert!(!serves(&live, "h0"));
    assert_eq!(off.turned_off(), std::slice::from_ref(&h0));
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(!serves(&live, "h0"));
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(text.contains(";off h0 "), "{text}");

    append_marks(&dir, &manager, &[turn(&example_served(&live), 3, false)]);
    head_to_the_file(&dir, &manager);
    generation(
        &manager,
        "note-again",
        super::super::tests::replace("notes/a.md", "y\n"),
        310,
    );
    assert!(serves(&live, "h0"));
    assert!(example_served(&live).turned_off().is_empty());
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 320));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(!text.contains(";off"), "{text}");
    assert!(text.contains("h0 "), "{text}");
}

/// A generation keeps a frozen zone frozen, though it builds the zone from its files, and a
/// generation that deletes the zone forgets its freeze.
#[cfg(debug_assertions)]
#[test]
fn a_generation_keeps_a_frozen_zone_frozen() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live, _replayed, serial) = frozen_start();
    generation(&manager, "note", note(), 300);
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        310,
    );
    assert!(manager.frozen.lock().unwrap().is_empty());
}

/// A start whose reconcile publishes a generation before the replay already publishes a frozen
/// zone frozen, because the check of the generation reads the journal too.
#[cfg(debug_assertions)]
#[test]
fn the_reconcile_of_a_start_publishes_a_frozen_zone_frozen() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (_manager, live, _replayed) = restarted_with(&dir, |manager| {
        generation(manager, "reconcile", note(), 250);
        let live = manager.live.as_ref().unwrap();
        assert_eq!(
            example_served(live).frozen(),
            Some(freeze_at(serial)),
            "the reconciled snapshot"
        );
    });
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
}

/// A zone that a generation deletes keeps its journal, so a zone made again over it by a
/// generation is frozen again, as its journal says, in this process and after a restart alike.
#[cfg(debug_assertions)]
#[test]
fn a_zone_made_again_over_a_frozen_journal_is_frozen_alike() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live, _replayed, serial) = frozen_start();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        300,
    );
    assert!(manager.frozen.lock().unwrap().is_empty(), "deleted");
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        310,
    );
    let in_process = example_served(&live).frozen();
    assert_eq!(in_process, Some(freeze_at(serial)));
    assert_eq!(
        manager.frozen.lock().unwrap().get(&example_test()).copied(),
        in_process
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(
        example_served(&live).frozen(),
        in_process,
        "after a restart"
    );
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, _)| *zone == example_test()),
        "the journal is of another revision, so the zone is at its files: {:?}",
        replayed.at_files
    );
}

/// A generation that stops a frozen zone for the order of its marks drops it from the freezes
/// that the applier keeps, as the published zone is stopped and thawed.
#[cfg(debug_assertions)]
#[test]
fn a_generation_that_stops_a_frozen_zone_forgets_its_freeze() {
    let (dir, manager, live, _replayed, serial) = frozen_start();
    let mut change = Transaction::freeze(3, Serial::new(serial), 1_791_374_500, [7; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(serial + 1);
    append_marks(&dir, &manager, &[change]);
    generation(&manager, "note", note(), 300);
    let served = example_served(&live);
    assert!(served.stopped().is_some() && served.frozen().is_none());
    assert!(manager.frozen.lock().unwrap().is_empty());

    // A zone that this process holds stopped, whose journal replays and ends in a freeze, is
    // not kept frozen by a generation either.
    let (_dir, manager, live, _replayed, _serial) = frozen_start();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    generation(&manager, "note", note(), 300);
    assert_eq!(example_served(&live).frozen(), None);
    assert!(manager.frozen.lock().unwrap().is_empty());
}

/// A journal that the applier did not make, and that no revision marks, leaves its zone at
/// its files, and is read for its freeze all the same.
#[cfg(debug_assertions)]
#[test]
fn a_journal_of_unknown_origin_is_read_for_its_freeze() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("made while")),
        "{:?}",
        replayed.at_files
    );
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
}

/// A triggered checkpoint of a frozen zone is refused, whatever path brings it: the reading
/// of a trigger that does not read leads to it, and so does this direct call.
#[cfg(debug_assertions)]
#[test]
fn a_triggered_checkpoint_of_a_frozen_zone_is_refused() {
    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    let current = manager.generations.current().unwrap();
    let mut tried = manager.hold_applying_tried().unwrap();
    let error = manager
        .checkpoint_locked(
            tried.generation(),
            &example_test(),
            400,
            current,
            super::super::checkpoint::Asked::Trigger,
        )
        .expect_err("a trigger takes no frozen zone");
    assert!(error.to_string().contains("frozen"), "{error}");
}

/// A listed zone serves its files, and its journal is read all the same: a freeze at its end
/// publishes it frozen, and a change after the freeze stops it.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_is_read_for_its_freeze() {
    let listed = |transactions: &[Transaction]| {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut made =
            Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        for transaction in transactions {
            made.append(transaction).unwrap();
        }
        drop(made);
        let rename = |from: &str, to: &str| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        rename("journal_highest", "journal_highest_gone");
        generation_of_files(&manager, "note", note(), 250);
        rename("journal_highest_gone", "journal_highest");
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running).1, "the zone is listed");
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        (example_served(&live), replayed)
    };
    let mut change = Transaction::freeze(1, Serial::new(1), 1, [5; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(2);
    let freeze = Transaction::freeze(2, Serial::new(2), 1_791_374_400, [6; 16]);
    let (served, replayed) = listed(&[change.clone(), freeze.clone()]);
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, _)| *zone == example_test())
    );
    assert_eq!(served.frozen(), Some(freeze_at(2)));

    let mut after = change.clone();
    after.sequence = 3;
    after.serial_before = Serial::new(2);
    after.serial_after = Serial::new(3);
    let (served, replayed) = listed(&[change, freeze, after]);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("out of order")),
        "{:?}",
        replayed.stopped
    );
    assert_eq!(served.frozen(), None);
}

/// A freeze that the reconcile of a start cached is forgotten where the replay of the start then
/// stops the zone: here its journal cannot be opened for its appends.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_freeze_cached_by_the_reconcile_goes_where_the_start_stops_the_zone() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let path = journal(&dir);
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "reconcile", note(), 250);
        assert!(
            manager.frozen.lock().unwrap().contains_key(&example_test()),
            "the reconcile caches the freeze"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    });
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, _)| *zone == example_test()),
        "{:?}",
        replayed.stopped
    );
    assert!(manager.frozen.lock().unwrap().is_empty());
    assert_eq!(example_served(&live).frozen(), None);
}

/// A zone whose journal ends in a freeze, and that the rules of the set stop at the start, is
/// not kept frozen: the start keeps no freeze of a zone that it stops.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_that_the_start_stops_is_not_kept_frozen() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        super::super::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager.submit_update(command("u1", delete), 200).unwrap();
    generation_of_files(
        &manager,
        "forward",
        super::super::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        280,
    );
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("across the files")),
        "{:?}",
        replayed.stopped
    );
    assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
    assert!(manager.frozen.lock().unwrap().is_empty());
    assert_eq!(example_served(&live).frozen(), None);
}

/// A frozen zone takes no checkpoint from a trigger: the start notes it not, though it is past
/// its limit, and the tick drops an entry that names it.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_takes_no_checkpoint_from_a_trigger() {
    let (dir, manager, _live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            4,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        manager.set_checkpoint_limits_for_tests(1, u64::MAX)
    });
    assert!(!due(&manager), "not at the start");
    manager.note_due_for_tests(&example_test());
    assert!(
        manager
            .run_one_due_checkpoint(300, std::time::Instant::now(), false)
            .is_none()
    );
    assert!(!due(&manager), "the tick drops it");

    // The same zone with no freeze is due at the start, and the tick checkpoints it. A thaw
    // after the freeze is no control: it is a base, and no replay crosses it before its task.
    let (dir, manager, _live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        manager.set_checkpoint_limits_for_tests(1, u64::MAX)
    });
    assert!(due(&manager), "the control is due at the start");
    assert!(matches!(
        manager.run_one_due_checkpoint(300, std::time::Instant::now(), false),
        Some((_, Ok(super::super::Checkpointed::Made(_))))
    ));
}

/// A frozen zone takes no quiet checkpoint either: a generation that takes its policy away
/// notes it not, where the same zone with no freeze is noted quiet.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_takes_no_quiet_checkpoint() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    without_policy(&manager, 1_200);
    assert!(!due(&manager), "frozen");

    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    assert!(due(&manager), "the control is quiet");
}

/// The origin of the freezes of these tests: a person on the command line.
fn operator() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: "operator".into(),
    }
}

/// The transactions of the journal of `example-test` in `dir`.
fn journal_of(dir: &tempfile::TempDir) -> Vec<Transaction> {
    zone::journal::read(&std::fs::read(journal(dir)).unwrap())
        .unwrap()
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction)
        .collect()
}

/// The zone of [`serving`] after an update, frozen, with the freeze.
fn frozen_serving() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    zone::journal::Frozen,
) {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    (dir, manager, live, frozen)
}

/// A thaw whose `zones` in the config root is a link to a tree outside it names nothing of that
/// tree: the look at the directory of the zone and the list of the zones it can have moved to
/// go through held directories, and the link refuses both. The look and the list by path read
/// the tree outside, and the refusal named its zone.
#[test]
fn a_thaw_names_no_zone_of_a_tree_behind_a_link() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    let zones = dir.path().join("config/zones");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(outside.join("outside-test")).unwrap();
    std::fs::write(
        outside.join("outside-test/zone.toml"),
        "name = \"outside.test\"\n",
    )
    .unwrap();
    std::fs::rename(&zones, dir.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&outside, &zones).unwrap();
    let error = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .map(|_| ())
        .expect_err("a thaw through a link")
        .to_string();
    assert!(!error.contains("outside-test"), "{error}");
    assert!(error.contains("symbolic link"), "{error}");
}

/// A pass that asks where a new zone came from reads the `zone.toml` of each frozen zone of
/// the running generation through held directories and to its bound, so a pipe in its place
/// does not hold the pass. The read by the path waited on the pipe for a writer, holding the
/// lock of the applier. The new zone names the apex of the frozen one, so with the
/// `zone.toml` read it waits as that zone moved there and makes no command, and with a pipe
/// there nothing names that apex, so it is a command: the answer comes from the read.
#[test]
fn a_pass_does_not_wait_on_a_pipe_for_the_zone_toml_of_a_frozen_zone() {
    for piped in [false, true] {
        let (dir, manager, _live, _frozen) = frozen_serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let meta = manager
            .generations
            .directory(revision)
            .join("zones/example-test/zone.toml");
        if piped {
            std::fs::remove_file(&meta).unwrap();
            let made = std::process::Command::new("mkfifo")
                .arg(&meta)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
        }
        let new = dir.path().join("config/zones/new-test");
        std::fs::create_dir(&new).unwrap();
        std::fs::write(new.join("zone.toml"), "name = \"example.test\"\n").unwrap();
        std::fs::write(new.join("records.zone"), records_at(1, "; new\n")).unwrap();

        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reconciler = crate::watcher::Reconciler::new(Arc::new(manager));
            let done = reconciler.reconcile(500).map_err(|error| error.to_string());
            let _ = sent.send(done);
            drop(dir);
        });
        let done = got
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the pass waited on the pipe")
            .expect("the pass ends");
        // A new zone that waits makes no command. One that does not is a command, applied or
        // refused.
        let commands = done.applied.len() + done.refused.len();
        assert_eq!(commands > 0, piped, "piped {piped}: {done:?}");
    }
}

/// The `records.zone` of `example-test` in the config root.
fn root_records(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("config/zones/example-test/records.zone")
}

/// The records of `example-test` at serial `serial`, with `extra` lines after them.
fn records_at(serial: u32, extra: &str) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         ns IN A   192.0.2.1\n{extra}"
    )
}

/// A thaw of the frozen zone of [`frozen_serving`] by hand, as the command applier takes it
/// from any caller: its `records.zone` replaced by `records`, with `thaw` as the transaction.
fn thaw_command(name: &str, records: String, thaw: crate::generation::ThawRecord) -> Command {
    Command {
        id: id(name),
        origin: operator(),
        revision: None,
        payload: Payload::Thaw {
            zone: example_test(),
            files: vec![Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records,
            }],
            thaw,
        },
    }
}

/// The thaw that follows `frozen`, to serial `serial`.
fn thaw_of(frozen: zone::journal::Frozen, serial: u32) -> crate::generation::ThawRecord {
    crate::generation::ThawRecord {
        zone: "example-test".into(),
        sequence: frozen.sequence + 1,
        serial_before: frozen.serial,
        serial_after: Serial::new(serial),
        time: 1_791_400_000,
        command: [9; 16],
        bumped_from: None,
    }
}

/// The applier holds a thaw to its journal and its files whoever sends it, before it stages
/// anything: a thaw of another sequence or from another serial than the freeze, a file at
/// another serial than the thaw, and a changed record at the serial of the freeze are refused.
/// The right thaw makes a generation that commits it, marks it as base and head, and serves the
/// zone thawed.
#[test]
fn the_applier_holds_a_thaw_to_its_journal_and_its_files() {
    let (_dir, manager, live, frozen) = frozen_serving();
    let next = frozen.serial.plus(1);
    let edit = || records_at(next.value(), "new IN A 192.0.2.9\n");
    let wrong = [
        (
            crate::generation::ThawRecord {
                sequence: frozen.sequence + 2,
                ..thaw_of(frozen, next.value())
            },
            edit(),
            "does not end in the freeze",
        ),
        (
            crate::generation::ThawRecord {
                serial_before: frozen.serial.plus(7),
                ..thaw_of(frozen, next.value())
            },
            edit(),
            "does not end in the freeze",
        ),
        (
            thaw_of(frozen, next.plus(1).value()),
            edit(),
            "another serial",
        ),
        (
            thaw_of(frozen, frozen.serial.value()),
            records_at(frozen.serial.value(), "new IN A 192.0.2.9\n"),
            "the serial did not move",
        ),
    ];
    let revision = manager.generations.current().unwrap();
    for (number, (thaw, records, says)) in wrong.into_iter().enumerate() {
        let error = manager
            .submit(thaw_command(&format!("thaw-{number}"), records, thaw), 400)
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }

    let applied = manager
        .submit(
            thaw_command("thaw-right", edit(), thaw_of(frozen, next.value())),
            410,
        )
        .unwrap();
    assert!(holds_new(&live), "the edit serves");
    assert_eq!(example_served(&live).frozen(), None);
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws, [thaw_of(frozen, next.value())]);
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.head, marks.base);
    assert_eq!(marks.base.sequence, frozen.sequence + 1);
    assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
}

/// After the flip of its generation and before the publish, the applier appends the thaw to
/// the journal: the zone is thawed, its files take changes, it takes an update, and a start
/// reads it thawed.
#[test]
fn a_thaw_is_appended_after_its_flip() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let next = frozen.serial.plus(1);
    manager
        .submit(
            thaw_command(
                "thaw-right",
                records_at(next.value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, next.value()),
            ),
            410,
        )
        .unwrap();
    assert_eq!(
        *journal_of(&dir).last().unwrap(),
        thaw_of(frozen, next.value()).transaction()
    );
    assert_eq!(
        manager.files_held(&example_test()),
        super::super::Held::Free
    );
    manager
        .submit_update(command("u-after", add("after", 7)), 500)
        .expect("a thawed zone takes an update");
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.frozen.is_empty() && replayed.stopped.is_empty());
    assert!(holds_new(&live));
}

/// A record turned off, or turned on, is a change of the records, so a thaw that moves one at
/// the serial of the freeze is refused, and one at a serial ahead is taken, through the wrap
/// of RFC 1982 too.
#[test]
fn a_record_turned_off_is_a_change_for_the_serial() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live, frozen) = frozen_serving();
    // The records of the zone at the freeze: its files, with h0 from the update.
    assert!(
        example_served(&live)
            .holds()
            .any(|record| record.name.to_string().starts_with("h0."))
    );
    let at_freeze = records_at(frozen.serial.value(), "h0 IN A 192.0.2.1\n");
    let turned = |serial: u32| {
        at_freeze
            .replace(&format!("( {} ", frozen.serial), &format!("( {serial} "))
            .replace("h0 IN A 192.0.2.1\n", ";off h0 IN A 192.0.2.1\n")
    };
    let error = manager
        .submit(
            thaw_command(
                "thaw-equal",
                turned(frozen.serial.value()),
                thaw_of(frozen, frozen.serial.value()),
            ),
            400,
        )
        .expect_err("turned off at the serial of the freeze");
    assert!(
        error.to_string().contains("the serial did not move"),
        "{error}"
    );
    manager
        .submit(
            thaw_command(
                "thaw-ahead",
                turned(frozen.serial.plus(1).value()),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            410,
        )
        .expect("turned off at a serial ahead");
    assert!(
        example_served(&live)
            .turned_off()
            .iter()
            .any(|record| record.name.to_string().starts_with("h0.")),
        "served off"
    );

    // A freeze at the highest serial, and a thaw at 0, which RFC 1982 reads as ahead.
    let (_dir, manager, live) = serving();
    generation(
        &manager,
        "highest",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: records_at(u32::MAX, "x IN A 192.0.2.5\n"),
        },
        150,
    );
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-max"), operator(), 200)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(frozen.serial, u32::MAX);
    let turned = |serial: u32| records_at(serial, ";off x IN A 192.0.2.5\n");
    let error = manager
        .submit(
            thaw_command("thaw-max", turned(u32::MAX), thaw_of(frozen, u32::MAX)),
            300,
        )
        .expect_err("turned off at the highest serial again");
    assert!(
        error.to_string().contains("the serial did not move"),
        "{error}"
    );
    manager
        .submit(
            thaw_command("thaw-wrap", turned(0), thaw_of(frozen, 0)),
            310,
        )
        .expect("0 is ahead of the highest serial");
    assert_eq!(example_served(&live).frozen(), None);
}

/// The applier refuses a thaw of a zone that is stopped, whoever sends it, as the thaw command
/// does before its row.
#[test]
fn the_applier_refuses_a_thaw_of_a_stopped_zone() {
    let (_dir, manager, _live, frozen) = frozen_serving();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    let error = manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), ""),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            400,
        )
        .expect_err("a stopped zone");
    assert!(error.to_string().contains("is stopped"), "{error}");
}

/// Right before the append after the flip, the applier reads the journal again, and holds it to
/// the whole rule: a journal put in its place, with the same transactions and another id, takes
/// no thaw, and the zone is stopped for the start to finish.
#[test]
fn a_journal_put_in_place_before_the_append_takes_no_thaw() {
    let (dir, manager, live, frozen) = frozen_serving();
    super::super::thaw::REPLACE_BEFORE_THAW_APPEND.with(|replace| replace.set(true));
    manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            400,
        )
        .unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(reading.header.id.octets(), [0x55; 16]);
    assert_eq!(
        reading.transactions.last().unwrap().0.kind,
        zone::journal::Kind::Freeze,
        "no thaw in the journal put in place"
    );
    assert!(example_served(&live).stopped().is_some());
}

/// A thaw nested in a batch is refused: it commits a transaction of the journal, so it is a
/// command on its own.
#[test]
fn a_thaw_in_a_batch_is_refused() {
    let (_dir, manager, _live, frozen) = frozen_serving();
    let thaw = thaw_command(
        "thaw-1",
        records_at(frozen.serial.plus(1).value(), ""),
        thaw_of(frozen, frozen.serial.plus(1).value()),
    );
    let error = manager
        .submit(
            Command {
                payload: Payload::Batch(vec![thaw.payload]),
                ..thaw_command("batch", String::new(), thaw_of(frozen, 0))
            },
            400,
        )
        .expect_err("no thaw in a batch");
    assert!(
        error.to_string().contains("a command on its own"),
        "{error}"
    );
}

/// A thaw with a new record and a larger serial makes a generation that serves the record,
/// commits the thaw and marks it as both base and head, and appends it after the flip. The
/// zone is thawed, its files take changes, and an update is accepted again.
#[test]
fn a_thaw_with_a_new_record_and_a_larger_serial_serves_it() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let super::super::Thaw::Made(applied) = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert!(holds_new(&live), "the edit serves");
    assert_eq!(example_served(&live).frozen(), None);
    let transactions = journal_of(&dir);
    let thaw = transactions.last().unwrap();
    assert_eq!(thaw.kind, zone::journal::Kind::Thaw);
    assert_eq!(thaw.sequence, frozen.sequence + 1);
    assert_eq!(
        (thaw.serial_before, thaw.serial_after),
        (frozen.serial, frozen.serial.plus(1))
    );
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws.len(), 1);
    assert_eq!(record.thaws[0].transaction(), *thaw);
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.base, marks.head);
    assert_eq!(marks.base.sequence, thaw.sequence);
    assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
    assert_eq!(
        manager.files_held(&example_test()),
        super::super::Held::Free
    );
    manager
        .submit_update(command("u-after", add("after", 7)), 500)
        .expect("a thawed zone takes an update");
    // A start reads the zone thawed.
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.frozen.is_empty());
    assert!(holds_new(&live));
}

/// A thaw whose records changed and whose serial did not move is refused, names both serials,
/// and writes nothing: the zone stays frozen. A thaw that changes no record needs no new
/// serial.
#[test]
fn a_thaw_holds_a_changed_zone_to_a_larger_serial() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let journal_bytes = std::fs::read(journal(&dir)).unwrap();
    let revision = manager.generations.current().unwrap();
    let error = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .expect_err("the serial did not move");
    let text = error.to_string();
    assert!(text.contains("takes no thaw"), "{text}");
    assert!(
        text.contains(&format!("serial {}", frozen.serial))
            && text.contains("the freeze at serial"),
        "{text}"
    );
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
    assert!(manager.control.get(&id("thaw-1")).unwrap().is_none());
    assert_eq!(example_served(&live).frozen(), Some(frozen));

    // The same records, laid out anew, are no change, and the thaw takes them at the serial
    // of the freeze.
    let (dir, manager, live, _frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-2"),
            operator(),
            410,
            crate::ThawSerial::AsWritten,
        )
        .expect("no change needs no new serial");
    assert_eq!(example_served(&live).frozen(), None);
}

/// A thaw whose generation is made and whose append fails says so: the revision commits the
/// thaw, and the start appends it.
#[test]
fn a_thaw_whose_append_fails_says_that_the_start_finishes_it() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let super::super::Thaw::Unfinished { applied, why } = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw waits for the start");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    assert!(why.contains("a write that fails, for a test"), "{why}");
    assert!(example_served(&live).stopped().is_some());
}

/// How many copies of overwritten edits the state root of `dir` holds.
fn rescued(dir: &tempfile::TempDir) -> usize {
    std::fs::read_dir(dir.path().join("state/overwritten")).map_or(0, Iterator::count)
}

/// The edit of `example-test` at the serial of `frozen`, written into the config root, and the
/// text that `--serial-bump` makes of it.
fn bump_edit(dir: &tempfile::TempDir, frozen: zone::journal::Frozen) -> (String, String) {
    let edit = records_at(
        frozen.serial.value(),
        "; kept by hand\nnew IN A 192.0.2.9\n",
    );
    std::fs::write(root_records(dir), &edit).unwrap();
    let bumped = edit.replace(
        &format!("( {} ", frozen.serial),
        &format!("( {} ", frozen.serial.plus(1)),
    );
    (edit, bumped)
}

/// Run `thaw` under a crash at `at`, as a crash leaves the roots: the panic is caught, and the
/// manager is dropped.
fn thaw_crashing(manager: ConfigManager, at: super::super::CrashBefore) {
    super::super::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let thawed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
    }));
    assert!(thawed.is_err(), "the crash at {at:?} came: {thawed:?}");
    super::super::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
}

/// The start after a crash in a bumped thaw, and the first pass of the watcher: the root holds
/// the bumped text, no copy of the edit is kept, the pass imports nothing, and the zone serves
/// the bumped serial.
fn assert_bumped_after_start(dir: &tempfile::TempDir, bumped: &str, serial: u32) {
    let (manager, live, _) = restarted(dir);
    assert_eq!(std::fs::read_to_string(root_records(dir)).unwrap(), bumped);
    assert_eq!(rescued(dir), 0, "no copy of the edit");
    let running = manager.generations.current().unwrap();
    let manager = Arc::new(manager);
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(500)
        .unwrap();
    assert!(
        done.applied.is_empty(),
        "the pass imports nothing: {done:?}"
    );
    assert!(
        done.refused.is_empty(),
        "the pass refuses nothing: {done:?}"
    );
    assert_eq!(manager.generations.current().unwrap(), running);
    assert_eq!(example_served(&live).soa().serial, serial);
    assert_eq!(std::fs::read_to_string(root_records(dir)).unwrap(), bumped);
}

/// A bumped thaw binds the digest of the text that the bump replaced to its generation, and
/// its projection writes the bumped text over that text with no copy of it. A later edit of
/// another text is an edit still, and the watcher imports it. Review found the projection
/// keeping the edit at the old serial as overwritten.
#[test]
fn a_bumped_thaw_keeps_no_copy_of_the_edit_that_it_took() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let super::super::Thaw::Made(applied) = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0, "no copy of the edit");
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    use sha2::Digest as _;
    assert_eq!(
        record.thaws[0].bumped_from,
        Some(<[u8; 32]>::from(sha2::Sha256::digest(edit.as_bytes())))
    );
    // A thaw that moves no serial binds nothing.
    let (dir_kept, manager_kept, _live_kept, frozen_kept) = frozen_serving();
    std::fs::write(
        root_records(&dir_kept),
        records_at(frozen_kept.serial.plus(5).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let super::super::Thaw::Made(kept) = manager_kept
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    let record = manager_kept
        .recorded_generation(kept.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws[0].bumped_from, None);

    // Another text after the thaw is somebody's edit: the pass takes it as one, and refuses it
    // as a hand edit of a dynamic zone, and the text stays.
    let later = records_at(
        frozen.serial.plus(7).value(),
        "new IN A 192.0.2.9\nlater IN A 192.0.2.10\n",
    );
    std::fs::write(root_records(&dir), &later).unwrap();
    let manager = Arc::new(manager);
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(500)
        .unwrap();
    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert!(
        done.refused[0].1.contains("freeze the zone first"),
        "{done:?}"
    );
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), later);
}

/// A crash after the flip of a bumped thaw and before its projection leaves the edit at the old
/// serial in the config root. The start writes the bumped text over it with no copy, and the
/// watcher imports nothing. Review found the start keeping the edit, and the next pass
/// importing it back at the old serial.
#[test]
fn a_crash_past_the_flip_of_a_bumped_thaw_keeps_the_bump() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Projection);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_bumped_after_start(&dir, &bumped, frozen.serial.plus(1).value());
}

/// A crash before the flip of a bumped thaw leaves its generation staged. The recovery of the
/// start finishes it, and its record carries the digest, so the start writes the bumped text
/// over the edit with no copy, as after the flip.
#[test]
fn a_crash_before_the_flip_of_a_bumped_thaw_keeps_the_bump() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Flip);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_bumped_after_start(&dir, &bumped, frozen.serial.plus(1).value());
}

/// `static-test`, a zone with no update policy, frozen, with an edit in the config root that
/// keeps the serial of the freeze. Gives the dir, the manager, the live pointer, the edit, its
/// bumped text and the bumped serial.
fn frozen_static() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    String,
    String,
    u32,
) {
    let (dir, manager, live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&id, id_of("freeze-static"), operator(), 320)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    let path = dir.path().join("config/zones/static-test/records.zone");
    let edit = format!(
        "{}hand IN A 192.0.2.86\n",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &edit).unwrap();
    let bumped = edit.replace(
        &format!("( {} ", frozen.serial),
        &format!("( {} ", frozen.serial.plus(1)),
    );
    (
        dir,
        manager,
        live,
        edit,
        bumped,
        frozen.serial.plus(1).value(),
    )
}

/// The command id `text`.
fn id_of(text: &str) -> super::super::CommandId {
    super::super::tests::id(text)
}

/// The serial that `live` serves for `static-test`.
fn static_serial(live: &Live) -> u32 {
    (live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "static-test")
        .unwrap()
        .soa()
        .serial)
        .value()
}

/// A pass of the watcher over `manager`, which must import nothing and refuse nothing.
fn quiet_pass(manager: ConfigManager) -> Arc<ConfigManager> {
    let manager = Arc::new(manager);
    let running = manager.generations.current().unwrap();
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(500)
        .unwrap();
    assert!(
        done.applied.is_empty(),
        "the pass imports nothing: {done:?}"
    );
    assert!(
        done.refused.is_empty(),
        "the pass refuses nothing: {done:?}"
    );
    assert_eq!(manager.generations.current().unwrap(), running);
    manager
}

/// For a zone with no update policy, a crash after the flip of a bumped thaw and before its
/// projection: the start writes the bumped text, the watcher imports nothing at the old serial,
/// and the zone serves the bumped serial. Review found the import at the old serial untested.
#[test]
fn a_crash_past_the_flip_of_a_bumped_thaw_of_a_static_zone_keeps_the_bump() {
    let (dir, manager, _live, edit, bumped, serial) = frozen_static();
    let path = dir.path().join("config/zones/static-test/records.zone");
    super::super::CRASH_BEFORE.with(|crash| crash.set(Some(super::super::CrashBefore::Projection)));
    let thawed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.thaw(
            &zone::ZoneId::new("static-test").unwrap(),
            id_of("thaw-static"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
    }));
    assert!(thawed.is_err());
    super::super::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edit);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
    quiet_pass(manager);
    assert_eq!(static_serial(&live), serial);
}

/// A projection of a bumped thaw that fails, as on a full disk, leaves the edit at the old
/// serial in the config root of a running server. The pass of the watcher takes it as the
/// unfinished write of this server, not as an edit, imports nothing and puts the bumped text
/// back. Review found the watcher importing it at the old serial.
#[test]
fn a_bumped_thaw_whose_projection_fails_is_not_imported_back() {
    let (dir, manager, live, edit, bumped, serial) = frozen_static();
    let path = dir.path().join("config/zones/static-test/records.zone");
    super::super::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    let super::super::Thaw::Made(_) = manager
        .thaw(
            &zone::ZoneId::new("static-test").unwrap(),
            id_of("thaw-static"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edit);
    quiet_pass(manager);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
    assert_eq!(static_serial(&live), serial);
}

/// The binding of the text that a bump replaced ends once the record holds the bumped text:
/// the old text written back after the projection is an edit again. A start leaves it, and a
/// later projection keeps a copy of it. Review found it written over with no copy.
#[test]
fn the_old_text_after_the_projection_of_a_bumped_thaw_is_an_edit() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    let super::super::Thaw::Made(applied) = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    std::fs::write(root_records(&dir), &edit).unwrap();
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_eq!(rescued(&dir), 0);
    let generation = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    manager
        .project(&generation, super::super::Overwrite::Edits)
        .unwrap();
    assert_eq!(rescued(&dir), 1, "the edit is kept");
}

/// The applier holds the bump of a thaw to what the thaw read, whoever sends it: a digest of a
/// text that the config root does not hold, and a staged text that changes more than the
/// serial, are refused. The thaw with the right digest and the serial alone moved goes
/// through. Review found `bumped_from` unchecked.
#[test]
fn the_applier_holds_the_bump_of_a_thaw_to_the_text_it_replaced() {
    use sha2::Digest as _;
    let (dir, manager, live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let next = frozen.serial.plus(1);
    let digest = |text: &str| <[u8; 32]>::from(sha2::Sha256::digest(text.as_bytes()));
    let bound = |replaced| crate::generation::ThawRecord {
        bumped_from: Some(replaced),
        ..thaw_of(frozen, next.value())
    };
    let revision = manager.generations.current().unwrap();
    for (number, (thaw, records, says)) in [
        (
            bound(digest("a text the root does not hold")),
            bumped.clone(),
            "does not hold",
        ),
        (
            bound(digest(&edit)),
            format!("{bumped}more IN A 192.0.2.11\n"),
            "only its serial moved",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let error = manager
            .submit(thaw_command(&format!("thaw-{number}"), records, thaw), 400)
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }
    manager
        .submit(
            thaw_command("thaw-right", bumped, bound(digest(&edit))),
            410,
        )
        .unwrap();
    assert!(example_served(&live).frozen().is_none());
}

/// With the record of what this server wrote gone, a start after a crash in a bumped thaw, past
/// the flip or before it, writes the bumped text over the edit that the thaw took, and leaves
/// every other path of the config root as it is. Review found the start leaving the edit.
#[test]
fn a_start_with_no_record_writes_the_bump_alone() {
    for at in [
        super::super::CrashBefore::Projection,
        super::super::CrashBefore::Flip,
    ] {
        let (dir, manager, _live, frozen) = frozen_serving();
        let (_edit, bumped) = bump_edit(&dir, frozen);
        thaw_crashing(manager, at);
        std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
        let server = dir.path().join("config/server.toml");
        std::fs::write(&server, "# an edit by hand\n").unwrap();
        let (_manager, _live, _) = restarted(&dir);
        assert_eq!(
            std::fs::read_to_string(root_records(&dir)).unwrap(),
            bumped,
            "{at:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&server).unwrap(),
            "# an edit by hand\n",
            "{at:?}"
        );
        assert_eq!(rescued(&dir), 0, "{at:?}");
    }
}

/// A start with no record, after a crash in a bumped thaw, writes the bumped text through no
/// link and reads no file that is not regular: a zone directory that is a link to a place out
/// of the config root, which holds the edit, is left as it is, and a pipe in place of the
/// `records.zone` does not hold the start. Review found the path read and written as it stood.
#[test]
fn a_start_with_no_record_writes_the_bump_through_no_link_and_no_pipe() {
    // A link to a directory out of the config root that holds the edit.
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    let zone_dir = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    std::fs::rename(&zone_dir, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &zone_dir).unwrap();
    let _ = restarted(&dir);
    assert_eq!(
        std::fs::read_to_string(outside.join("records.zone")).unwrap(),
        edit,
        "the file out of the config root is unchanged"
    );

    // A pipe in place of the `records.zone`.
    let (dir, manager, _live, frozen) = frozen_serving();
    bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    std::fs::remove_file(root_records(&dir)).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(root_records(&dir))
        .status()
        .unwrap();
    assert!(made.success(), "a pipe");
    let (sent, received) = std::sync::mpsc::channel();
    let path = dir.path().to_path_buf();
    std::thread::spawn(move || {
        let live = Arc::new(Live::starting());
        let roots = crate::command::tests::roots_of_path(&path);
        let manager = ConfigManager::open(&roots).unwrap().with_live(live);
        let recovered = manager.recover(190).is_ok();
        let _ = sent.send(recovered);
    });
    let recovered = received
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the start does not wait on the pipe");
    assert!(recovered, "the recovery ends");
}

/// The applier reads the text that a bump replaced through held directories. The zone
/// directory swapped for a link to a place out of the config root that holds the edit, right
/// before the read opens it, is no text of the root, so the thaw bound to the digest of the
/// edit is refused. A read by the path followed the link and took the edit outside for the
/// text of the root.
#[test]
fn the_applier_reads_the_text_a_bump_replaced_through_no_link() {
    use sha2::Digest as _;
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let thaw = crate::generation::ThawRecord {
        bumped_from: Some(<[u8; 32]>::from(sha2::Sha256::digest(edit.as_bytes()))),
        ..thaw_of(frozen, frozen.serial.plus(1).value())
    };
    let zone = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let _hooked = {
        let (zone, outside, raised) = (zone.clone(), outside.clone(), fired.clone());
        crate::walk::hook(move |path, point| {
            if !raised.get() && point == crate::walk::Point::Directory && path == zone {
                raised.set(true);
                std::fs::rename(&zone, &outside).unwrap();
                std::os::unix::fs::symlink(&outside, &zone).unwrap();
            }
        })
    };
    let error = manager
        .submit(thaw_command("thaw-1", bumped, thaw), 400)
        .expect_err("the link was followed")
        .to_string();
    assert!(fired.get(), "the hook never ran");
    assert!(error.contains("does not hold"), "{error}");
}

/// A start with no record writes the bumped text through held directories: the zone
/// directory swapped for a link to a place out of the config root right before the start reads
/// the edit leaves the place out of the root as it was. A write by the path wrote there.
#[test]
fn a_start_with_no_record_writes_the_bump_through_no_swapped_link() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    let zone = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("records.zone"), &edit).unwrap();
    let moved = dir.path().join("moved");
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let _hooked = {
        let (zone, outside, raised) = (zone.clone(), outside.clone(), fired.clone());
        crate::walk::hook(move |path, point| {
            if !raised.get()
                && point == crate::walk::Point::File
                && path == zone.join("records.zone")
            {
                raised.set(true);
                std::fs::rename(&zone, &moved).unwrap();
                std::os::unix::fs::symlink(&outside, &zone).unwrap();
            }
        })
    };
    let _ = restarted(&dir);
    assert!(fired.get(), "the hook never ran");
    assert_eq!(
        std::fs::read_to_string(outside.join("records.zone")).unwrap(),
        edit,
        "the file out of the config root is unchanged"
    );
}

/// A crash before the record of a bumped thaw writes nothing: the start finds the zone frozen
/// and the edit in the config root, and a thaw with the bump then takes it.
#[test]
fn a_crash_before_the_record_of_a_bumped_thaw_writes_nothing() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, super::super::CrashBefore::Record);
    let (manager, live, _) = restarted(&dir);
    assert!(example_served(&live).frozen().is_some(), "still frozen");
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_eq!(rescued(&dir), 0);
    let super::super::Thaw::Made(_) = manager
        .thaw(
            &example_test(),
            id("thaw-2"),
            operator(),
            410,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
}

/// `--serial-bump` thaws an edit whose serial did not move: the SOA line takes the next serial
/// by the scheme of the zone, and the rest of the text stays as written. An edit whose serial
/// is ahead already, and an edit that changes no record, keep the serial as written.
#[test]
fn a_serial_bump_moves_only_the_serial_of_the_file() {
    let (dir, manager, live, frozen) = frozen_serving();
    let edit = records_at(
        frozen.serial.value(),
        "; kept by hand\nnew IN A 192.0.2.9\n",
    );
    std::fs::write(root_records(&dir), &edit).unwrap();
    let super::super::Thaw::Made(applied) = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    let next = frozen.serial.plus(1);
    assert_eq!(example_served(&live).soa().serial, next);
    assert!(holds_new(&live));
    let written = std::fs::read_to_string(
        manager
            .generations
            .directory(applied.revision)
            .join("zones/example-test/records.zone"),
    )
    .unwrap();
    assert_eq!(
        written,
        edit.replace(&format!("( {} ", frozen.serial), &format!("( {next} ")),
        "only the serial moves"
    );
    // The config root holds the moved serial too, so the next pass of the watcher reads no
    // edit that puts the old serial back.
    assert_eq!(
        std::fs::read_to_string(root_records(&dir)).unwrap(),
        written
    );

    // A serial ahead already stays as written.
    let (dir, manager, live, frozen) = frozen_serving();
    let ahead = frozen.serial.plus(5);
    std::fs::write(
        root_records(&dir),
        records_at(ahead.value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, ahead);

    // No change of the records needs no new serial.
    let (dir, manager, live, frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, frozen.serial);

    // A serial written below the freeze moves to the serial after the freeze, not after the
    // one written.
    let (dir, manager, live, frozen) = frozen_serving();
    let below = frozen.serial.minus(1).value();
    std::fs::write(
        root_records(&dir),
        records_at(below, "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, frozen.serial.plus(1));
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    assert!(
        text.contains(&format!("( {} ", frozen.serial.plus(1))),
        "{text}"
    );
}

/// An edit that adds an ANAME alone changes the records of the zone: at the serial of the
/// freeze it is refused, and `--serial-bump` moves the serial and serves the ANAME.
#[test]
fn an_aname_alone_is_a_change_of_the_records() {
    let (dir, manager, live, frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(
        root_records(&dir),
        format!("{text}www IN ANAME ns.example.test.\n"),
    )
    .unwrap();
    let error = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .expect_err("an ANAME is a change");
    assert!(error.to_string().contains("serial did not move"), "{error}");
    assert!(example_served(&live).frozen().is_some());
    manager
        .thaw(
            &example_test(),
            id("thaw-2"),
            operator(),
            410,
            crate::ThawSerial::Bump,
        )
        .unwrap();
    let served = example_served(&live);
    assert_eq!(served.soa().serial, frozen.serial.plus(1));
    assert_eq!(served.anames().len(), 1);
    assert_eq!(served.frozen(), None);
}

/// `--serial-bump` moves the serial by the scheme of `[zones]` of the running revision, at the
/// time of the thaw, and by the `serial` of the edited `zone.toml` where it names one.
#[test]
fn a_serial_bump_follows_the_scheme_of_the_zone() {
    let frozen_under = |table: &str| {
        let (dir, manager, live) = serving();
        scheme(&manager, "table", table, 140);
        update_n(&manager, 0, 200);
        manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        let serial = example_served(&live).soa().serial;
        let edit = records_at(serial.value(), "new IN A 192.0.2.9\n");
        std::fs::write(root_records(&dir), edit).unwrap();
        (dir, manager, live, serial)
    };
    let bump = |manager: &ConfigManager| {
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                NOON,
                crate::ThawSerial::Bump,
            )
            .unwrap();
    };
    // `date` in `[zones]`: the day of the thaw, 2026-10-16.
    let (_dir, manager, live, _) = frozen_under("date");
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

    // A live set that has published nothing holds no `[zones]` of the revision, so the
    // revision is read.
    let (_dir, manager, _live, _) = frozen_under("date");
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

    // `increment` in the edited `zone.toml` wins over `date` in `[zones]`.
    let (dir, manager, live, serial) = frozen_under("date");
    std::fs::write(
        dir.path().join("config/zones/example-test/zone.toml"),
        ZONE_META.replacen(
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"increment\"\n",
            1,
        ),
    )
    .unwrap();
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, serial.plus(1));
}

/// A serial bump of a `records.zone` that `$INCLUDE` splits is refused, and the zone stays
/// frozen: the text alone holds no whole zone to rewrite.
#[test]
fn a_serial_bump_of_a_split_file_is_refused() {
    let (dir, manager, live) = serving();
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
        content: content.into(),
    };
    let records = |serial: u32| {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.inc.test.\n\
             $INCLUDE extra.zone\n"
        )
    };
    generation(
        &manager,
        "add-inc",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"inc.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records(1)),
            file("extra.zone", "ns IN A 192.0.2.1\n"),
        ]),
        150,
    );
    let inc = zone::ZoneId::new("inc-test").unwrap();
    manager
        .freeze(&inc, id("freeze-inc"), operator(), 200)
        .unwrap();
    std::fs::write(
        dir.path().join("config/zones/inc-test/extra.zone"),
        "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
    )
    .unwrap();
    let error = manager
        .thaw(
            &inc,
            id("thaw-inc"),
            operator(),
            300,
            crate::ThawSerial::Bump,
        )
        .expect_err("a split file takes no bump");
    assert!(error.to_string().contains("$INCLUDE"), "{error}");
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &inc)
        .unwrap()
        .clone();
    assert!(served.frozen().is_some());
}

/// The refusal of a hand edit of `example-test` by `payload` as the command `name`: its
/// message, after a check that the running revision did not move.
fn refused_edit(manager: &ConfigManager, name: &str, payload: Payload) -> String {
    let revision = manager.generations.current().unwrap();
    let error = manager
        .submit(super::super::tests::command(name, payload), 400)
        .expect_err("the hand edit is refused");
    assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
    error.to_string()
}

/// A file of a zone, by its directory and its name.
fn zone_file(zone: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{zone}/{name}"))
}

/// A zone with an update policy takes no hand edit of a `*.zone` file, and the refusal names
/// the freeze: a `ReplaceFile` of `records.zone`, a `CreateFile` of a file that it does not
/// include, and a `DeleteFile` of one. A change of `zone.toml` that keeps the apex passes, and
/// a new apex is refused.
#[test]
fn a_hand_edit_of_a_zone_with_an_update_policy_is_refused() {
    let (_dir, manager, _live) = serving();
    let freeze = "freeze the zone first: tadoru zone freeze example-test";
    let replace = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
    );
    let text = refused_edit(&manager, "replace", replace);
    assert!(text.contains(freeze), "{text}");
    let create = Payload::CreateFile {
        path: zone_file("example-test", "spare.zone"),
        content: "spare IN A 192.0.2.81\n".into(),
    };
    assert!(refused_edit(&manager, "create", create).contains(freeze));

    // A zone made with a file that it does not include, in one command, which passes.
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: zone_file("spare-test", name),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "spare.test");
    let records = ZONE_RECORDS.replace("example.test", "spare.test");
    generation(
        &manager,
        "spare",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
            files("old.zone", "old IN A 192.0.2.82\n"),
        ]),
        300,
    );
    let delete = Payload::DeleteFile {
        path: zone_file("spare-test", "old.zone"),
    };
    let text = refused_edit(&manager, "delete", delete);
    assert!(text.contains("tadoru zone freeze spare-test"), "{text}");

    // `zone.toml`: the policy alone changes no record, and a new apex is an edit.
    let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
    assert_ne!(policy, ZONE_META);
    generation(
        &manager,
        "policy",
        super::super::tests::replace("zones/example-test/zone.toml", &policy),
        310,
    );
    let apex = super::super::tests::replace(
        "zones/example-test/zone.toml",
        &ZONE_META.replace("example.test", "other.test"),
    );
    assert!(refused_edit(&manager, "apex", apex).contains(freeze));
}

/// A command that deletes a whole zone passes and keeps its journal, and so does one that
/// makes it again where no zone of the id is. A `Batch` that deletes the zone and makes it again
/// under the same id is an edit, whatever its bytes.
#[test]
fn a_zone_deleted_and_made_again_in_one_command_is_a_hand_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let file = |name: &str| zone_file("example-test", name);
    let delete = || {
        vec![
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
            Payload::DeleteFile {
                path: file("records.zone"),
            },
        ]
    };
    let create = || {
        vec![
            Payload::CreateFile {
                path: file("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: file("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]
    };
    let again = Payload::Batch(delete().into_iter().chain(create()).collect());
    let text = refused_edit(&manager, "again", again);
    assert!(text.contains("tadoru zone freeze example-test"), "{text}");
    generation(&manager, "delete", Payload::Batch(delete()), 300);
    assert!(
        journal(&dir).exists(),
        "the journal of a deleted zone is kept"
    );
    generation(&manager, "create", Payload::Batch(create()), 310);
}

/// A zone of the running revision whose files do not read refuses a hand edit with the reason,
/// because nothing says what the edit changes.
#[test]
fn a_hand_edit_over_a_zone_that_does_not_read_is_refused() {
    let (_dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    // The record of the running revision holds another digest of `zone.toml` than its file,
    // so its zone does not read.
    let mut parent = manager.recorded_generation(revision).unwrap().unwrap();
    let meta = std::path::Path::new("zones/example-test/zone.toml");
    parent
        .manifest
        .iter_mut()
        .find(|entry| entry.path == meta)
        .unwrap()
        .digest = [0; 32];
    let content = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
    let mut files = manager.files_of(revision).unwrap();
    let path = std::path::PathBuf::from("zones/example-test/records.zone");
    let scope = super::super::scope_of(&path);
    files.insert(path.clone(), (content.clone().into_bytes(), scope));
    let payload = Payload::ReplaceFile { path, content };
    let error = manager
        .check_hand_edit(&payload, Some(&parent), &files)
        .expect_err("nothing says what the edit changes");
    assert!(
        error
            .to_string()
            .contains("zone example-test of the running revision does not read"),
        "{error}"
    );
}

/// A zone with no update policy whose journal holds changes past the base of the running
/// generation takes no hand edit, and the refusal names the five minutes and the freeze. After
/// a checkpoint, the same edit passes. A journal that does not read refuses the edit with its
/// reason.
#[test]
fn a_hand_edit_in_the_quiet_minutes_is_refused() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    // The policy goes, and the change waits in the journal for the quiet checkpoint.
    generation(
        &manager,
        "static",
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        210,
    );
    let edit = |name: &str| {
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}{name} IN A 192.0.2.83\n"),
        )
    };
    let text = refused_edit(&manager, "early", edit("early"));
    assert!(
        text.contains("five minutes")
            && text.contains("freeze the zone first: tadoru zone freeze example-test"),
        "{text}"
    );
    manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 220)
        .unwrap();
    generation(&manager, "late", edit("late"), 230);

    // A journal that does not read says nothing of what its zone holds.
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    let text = refused_edit(&manager, "unread", edit("unread"));
    assert!(text.contains("its journal does not read"), "{text}");
}

/// A zone that the running generation lists in `unmarked` serves its files with no replay, so
/// it takes a hand edit, update policy and all.
#[test]
fn a_listed_zone_takes_a_hand_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    // The setup lists the zone through a hand edit that the check refuses, on a thread of its
    // own, so this thread still checks.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            with_records(&manager, "host IN A 192.0.2.80\n");
        });
    });
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    generation(
        &manager,
        "listed",
        super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}other IN A 192.0.2.84\n"),
        ),
        300,
    );
}

/// A listed zone that a remake anchored replays its journal from the remake, so a hand edit
/// after an update of it is refused like that of any dynamic zone. With the policy gone, the
/// edit waits for the checkpoint, and passes after it.
#[test]
fn a_listed_zone_that_a_remake_anchored_takes_no_hand_edit_past_its_updates() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            with_records(&manager, "host IN A 192.0.2.80\n");
        });
    });
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .submit_update(command("u2", add("b", 2)), 600)
        .unwrap();
    assert_eq!(running_record(&manager).1, ["example-test"]);
    let edit = |name: &str| {
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}{name} IN A 192.0.2.87\n"),
        )
    };
    let text = refused_edit(&manager, "anchored", edit("anchored"));
    assert!(
        text.contains("freeze the zone first: tadoru zone freeze example-test"),
        "{text}"
    );
    generation(
        &manager,
        "static",
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        610,
    );
    let text = refused_edit(&manager, "early", edit("early"));
    assert!(text.contains("five minutes"), "{text}");
    manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 620)
        .unwrap();
    generation(&manager, "late", edit("late"), 630);
}

/// A zone with an update policy that the start stops, or whose journal does not read, takes no
/// freeze, so the refusal of its hand edit names the way back to a journal, not the freeze.
#[test]
fn a_stopped_zone_refuses_a_hand_edit_with_the_way_back_to_its_journal() {
    let edit = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.88\n"),
    );
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    // A fresh process reads the journal itself.
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    let text = refused_edit(&manager, "unread", edit.clone());
    assert!(
        text.contains("tadoru zone journal remake") && !text.contains("freeze the zone first"),
        "{text}"
    );
    drop(manager);
    // The start stops the zone for its journal.
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let text = refused_edit(&manager, "stopped", edit);
    assert!(
        text.contains("is stopped")
            && text.contains("tadoru zone journal remake")
            && !text.contains("freeze the zone first"),
        "{text}"
    );
}

/// A zone stopped for a damaged tail after its freeze takes no thaw, no freeze and no remake,
/// and a cut at the freeze passes every check. So the refusal of its hand edit names that cut,
/// and no backup.
#[test]
fn a_stopped_zone_whose_journal_ends_in_a_freeze_names_the_cut() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
    );
    let text = refused_edit(&manager, "dead-end", edit);
    assert!(
        text.contains("tadoru zone journal cut example-test") && !text.contains("backup"),
        "{text}"
    );
}

/// A zone stopped for a damaged tail after its freeze, whose journal header holds a base
/// checksum that the ledger does not keep, takes no cut at the freeze: the ledger refuses it.
/// So the refusal of its hand edit names the dead end and the backup, and no journal command. A
/// base moved past the freeze leaves no freeze that reads, which is the dead end that the
/// message of a stopped zone with no freeze names.
#[test]
fn a_stopped_frozen_zone_whose_base_checksum_moved_names_only_a_backup() {
    let (dir, manager, _live, frozen) = frozen_serving();
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    header.base_checksum[0] ^= 1;
    let mut changed = Vec::new();
    header.write(&mut changed);
    changed.extend_from_slice(&bytes[length..]);
    changed.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &changed).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
    );
    let text = refused_edit(&manager, "moved-checksum", edit);
    assert!(
        text.contains("known dead end")
            && text.contains("backup")
            && !text.contains("tadoru zone journal"),
        "{text}"
    );
    drop(manager);
    let cut = stopped(&dir)
        .decide_cut(&example_test(), Some(frozen.sequence))
        .map(drop)
        .expect_err("the cut that the message does not name is refused");
    assert!(cut.to_string().contains("the ledger keeps base"), "{cut}");
}

/// A frozen zone stopped for a damaged tail after its freeze comes back by a cut at the freeze:
/// the cut keeps the freeze, the next start finds the zone frozen at its files, and the thaw
/// takes an edit. A cut below the freeze, and a remake, would drop it, and are refused.
#[test]
fn a_cut_at_the_freeze_brings_a_damaged_frozen_zone_back() {
    let (dir, manager, _live, frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    drop(manager);

    let below = stopped(&dir)
        .decide_cut(&example_test(), Some(frozen.sequence - 1))
        .map(drop)
        .expect_err("a cut below the freeze drops it");
    assert!(below.to_string().contains("would drop it"), "{below}");
    let remake = stopped(&dir)
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a remake drops the freeze");
    assert!(
        remake.to_string().contains("remake would drop it"),
        "{remake}"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut at the freeze");
    };
    assert_eq!(cut.at(), frozen.sequence);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        example_served(&live).frozen().map(|now| now.sequence),
        Some(frozen.sequence)
    );
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            600,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert!(holds_new(&live));
    assert_eq!(example_served(&live).frozen(), None);
}

/// A frozen zone whose freeze frame is damaged reads as no freeze, so no journal command keeps
/// it: the refusal of its hand edit names that dead end and a backup, not the cut.
#[test]
fn a_stopped_zone_with_a_damaged_freeze_frame_names_a_backup() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.91\n"),
    );
    let text = refused_edit(&manager, "dead-end", edit);
    assert!(
        text.contains("known dead end")
            && text.contains("backup")
            && !text.contains("cut the journal back to the freeze"),
        "{text}"
    );
}

/// A cut that keeps the freeze that a thaw of the running generation follows would end the wait
/// for that thaw with no thaw, so it is refused, and the wait stays for the start.
#[test]
fn a_cut_at_a_freeze_that_a_thaw_waits_for_is_refused() {
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let super::super::Thaw::Unfinished { .. } = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw waits for the start");
    };
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let error = stopped(&dir)
        .decide_cut(&example_test(), None)
        .map(drop)
        .expect_err("the cut would end the wait with no thaw");
    assert!(
        error.to_string().contains("waits to be appended"),
        "{error}"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
}

/// A zone with no update policy, `static-test`, made by revision 1 of its own and edited once
/// by hand, and the revision that made it.
fn static_zone(manager: &ConfigManager) -> u64 {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: zone_file("static-test", name),
        content: content.into(),
    };
    let records = ZONE_RECORDS.replace("example.test", "static.test");
    generation(
        manager,
        "static",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"static.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records),
        ]),
        300,
    );
    let made = manager.generations.current().unwrap().unwrap();
    generation(
        manager,
        "static-edit",
        super::super::tests::replace(
            "zones/static-test/records.zone",
            &format!("{records}host IN A 192.0.2.85\n"),
        ),
        310,
    );
    made
}

/// A command that changes a file of a frozen zone is refused, whatever the file and whatever
/// the zone: its edits wait in the configuration root for the thaw. A command that deletes the
/// frozen zone whole is refused too, and a change of another file passes.
#[test]
fn a_command_that_changes_a_file_of_a_frozen_zone_is_refused() {
    let (_dir, manager, live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    let frozen = "zone static-test is frozen: edit the files in the configuration root, then \
                  tadoru zone thaw static-test";
    let records = super::super::tests::replace(
        "zones/static-test/records.zone",
        &format!(
            "{}other IN A 192.0.2.86\n",
            ZONE_RECORDS.replace("example.test", "static.test")
        ),
    );
    let text = refused_edit(&manager, "records", records);
    assert!(text.contains(frozen), "{text}");
    // The freeze comes before the check of the files: a text that does not read, and a
    // deletion that leaves the zone without its records, are refused for the freeze.
    let broken = super::super::tests::replace("zones/static-test/records.zone", "@ IN SOA (((\n");
    assert!(refused_edit(&manager, "broken", broken).contains(frozen));
    let records_gone = Payload::DeleteFile {
        path: zone_file("static-test", "records.zone"),
    };
    assert!(refused_edit(&manager, "gone", records_gone).contains(frozen));
    let meta = super::super::tests::replace(
        "zones/static-test/zone.toml",
        "name = \"static.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n# a note\n",
    );
    assert!(refused_edit(&manager, "meta", meta.clone()).contains(frozen));
    let batch = Payload::Batch(vec![note(), meta]);
    assert!(refused_edit(&manager, "batch", batch).contains(frozen));
    let delete = Payload::Batch(vec![
        Payload::DeleteFile {
            path: zone_file("static-test", "zone.toml"),
        },
        Payload::DeleteFile {
            path: zone_file("static-test", "records.zone"),
        },
    ]);
    let text = refused_edit(&manager, "delete", delete);
    assert!(text.contains("thaw it first"), "{text}");
    generation(&manager, "note", note(), 330);
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &id)
        .unwrap()
        .clone();
    assert!(served.frozen().is_some());
}

/// A change of a frozen zone is [`CommandError::Frozen`], a conflict with the state of the zone
/// that its thaw ends: an edit of a file, a `Set` of `zone.toml`, a deletion of the zone and a
/// rollback over it. A hand edit that the zone cannot take for another reason stays
/// [`CommandError::Invalid`]. The API answers the first with a 409 and the second with a 422.
#[test]
fn a_change_of_a_frozen_zone_is_a_conflict_and_other_refusals_stay_invalid() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    // A zone with an update policy takes no hand edit of its records, and is not frozen.
    let dynamic = super::super::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}other IN A 192.0.2.86\n"),
    );
    let error = manager
        .submit(super::super::tests::command("dynamic", dynamic), 315)
        .expect_err("a hand edit of a dynamic zone");
    assert!(matches!(error, CommandError::Invalid(_)), "{error}");
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    let set = Payload::Set {
        path: zone_file("static-test", "zone.toml"),
        setting: String::from("enabled"),
        value: String::from("false"),
    };
    let delete = Payload::Batch(vec![
        Payload::DeleteFile {
            path: zone_file("static-test", "zone.toml"),
        },
        Payload::DeleteFile {
            path: zone_file("static-test", "records.zone"),
        },
    ]);
    let back = Payload::Rollback { to: made };
    // A key that the file cannot hold: its files do not build, and the freeze still comes
    // first.
    let unwritable = Payload::Set {
        path: zone_file("static-test", "zone.toml"),
        setting: String::from("nosuch.key"),
        value: String::from("1"),
    };
    for (name, payload) in [
        ("set", set),
        ("delete", delete),
        ("back", back),
        ("unwritable", unwritable),
    ] {
        let error = manager
            .submit(super::super::tests::command(name, payload), 330)
            .expect_err("a change of a frozen zone");
        assert!(matches!(error, CommandError::Frozen(_)), "{name}: {error}");
        assert!(error.to_string().contains("frozen"), "{name}: {error}");
    }
}

/// An `Unset` of a key of a frozen zone meets the freeze as a `Set` of the key does: a key
/// the file holds, a key it does not hold, so that the files do not change, and a key that
/// cannot be taken out, so that the files do not build. Each is [`CommandError::Frozen`], and
/// the file stays as it was.
#[test]
fn an_unset_of_a_frozen_zone_meets_the_freeze_as_a_set_does() {
    let (_dir, manager, _live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(&id, super::super::tests::id("freeze"), operator(), 320)
        .unwrap();
    let revision = manager.generations.current().unwrap();
    let meta = zone_file("static-test", "zone.toml");
    let before = manager.files_of(revision.unwrap()).unwrap()[&meta].clone();
    let unset = |setting: &str| Payload::Unset {
        path: meta.clone(),
        setting: setting.into(),
    };
    let set = Payload::Set {
        path: meta.clone(),
        setting: String::from("kind"),
        value: String::from("\"primary\""),
    };
    for (name, payload) in [
        ("set", set),
        ("unset", unset("kind")),
        ("absent", unset("enabled")),
        ("unwritable", unset("nosuch.key")),
        ("batch", Payload::Batch(vec![unset("kind")])),
    ] {
        let error = manager
            .submit(super::super::tests::command(name, payload), 330)
            .expect_err("a change of a frozen zone");
        assert!(matches!(error, CommandError::Frozen(_)), "{name}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
    }
    let after = manager.files_of(revision.unwrap()).unwrap()[&meta].clone();
    assert_eq!(after, before);
}

/// An `Unset` of a key of `zone.toml` of a zone with an update policy meets the rule of a hand
/// edit as a `Set` does. Through a command, both of the same key pass, because neither moves
/// the apex, and the zone keeps its policy. No `Unset` can move an apex, so the refusal is
/// shown where the rule reads the zone of the running revision and it does not read: the
/// rule reads the path of the `Unset`, and refuses it as it refuses a `Set`.
#[test]
fn an_unset_of_a_dynamic_zone_meets_the_rule_of_a_hand_edit() {
    let (_dir, manager, live) = serving();
    let meta = zone_file("example-test", "zone.toml");
    let set = Payload::Set {
        path: meta.clone(),
        setting: String::from("default_ttl"),
        value: String::from("600"),
    };
    let unset = Payload::Unset {
        path: meta.clone(),
        setting: String::from("default_ttl"),
    };
    generation(&manager, "set", set.clone(), 300);
    generation(&manager, "unset", unset.clone(), 310);
    let revision = manager.generations.current().unwrap().unwrap();
    let text = manager.files_of(revision).unwrap()[&meta].0.clone();
    assert_eq!(String::from_utf8(text).unwrap(), ZONE_META);
    let id = zone::ZoneId::new("example-test").unwrap();
    let served = live.load();
    let zone = served.zones.iter().find(|zone| zone.id() == &id).unwrap();
    assert!(zone.policy().is_some());

    let mut parent = manager.recorded_generation(revision).unwrap().unwrap();
    parent
        .manifest
        .iter_mut()
        .find(|entry| entry.path == meta)
        .unwrap()
        .digest = [0; 32];
    let files = manager.files_of(revision).unwrap();
    for payload in [set, unset] {
        let error = manager
            .check_hand_edit(&payload, Some(&parent), &files)
            .expect_err("nothing says what the edit changes");
        assert!(
            error
                .to_string()
                .contains("zone example-test of the running revision does not read"),
            "{payload:?}: {error}"
        );
    }
}

/// `submit_on` answers a repeat that the ledger holds before it looks at its base, records
/// nothing where its base moved, and applies where its base runs.
#[test]
fn submit_on_answers_a_repeat_first_and_records_nothing_where_its_base_moved() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let command = super::super::tests::command("on-base", note());
    let error = manager
        .submit_on(command.clone(), base - 1, false, 300)
        .expect_err("a base that moved");
    assert!(matches!(error, CommandError::Moved { .. }), "{error}");
    assert!(manager.control.get(&command.id).unwrap().is_none());
    assert_eq!(manager.generations.current().unwrap(), Some(base));
    let applied = manager
        .submit_on(command.clone(), base, false, 310)
        .unwrap();
    assert_eq!(applied.revision, base + 1);
    // The base is the old one now, and the repeat still gets its first answer.
    let error = manager
        .submit_on(command, base, false, 320)
        .expect_err("a repeat");
    assert!(
        matches!(&error, CommandError::AlreadyApplied(again) if again.revision == base + 1),
        "{error}"
    );
    assert_eq!(manager.generations.current().unwrap(), Some(base + 1));
}

/// A queue of updates that a test gives the manager, which answers each call by the closure of its
/// name.
struct Queue {
    waiting: Box<dyn Fn(&zone::ZoneId) -> usize + Send + Sync>,
    longest: Box<dyn Fn(&zone::ZoneId) -> std::time::Duration + Send + Sync>,
    close: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
    open: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
}

impl super::super::UpdatesWaiting for Queue {
    fn waiting(&self, zone: &zone::ZoneId) -> usize {
        (self.waiting)(zone)
    }

    fn longest(&self, zone: &zone::ZoneId) -> std::time::Duration {
        (self.longest)(zone)
    }

    fn close(&self, zone: &zone::ZoneId) {
        (self.close)(zone);
    }

    fn open(&self, zone: &zone::ZoneId) {
        (self.open)(zone);
    }
}

/// A freeze waits until the queue of updates of its zone is empty before it takes the lock of
/// the applier: it asks the queue again until the queue says none, and then freezes. A queue
/// that never empties holds it back for the longest wait of an update at most, and the freeze
/// then goes on. The queue of another zone does not hold it.
#[test]
fn a_freeze_waits_for_the_queue_of_its_zone() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (_dir, manager, _live) = serving_with({
        let asked = Arc::clone(&asked);
        let (shut, opened) = (Arc::clone(&shut), Arc::clone(&opened));
        move |manager| {
            manager.with_updates_waiting(Box::new(Queue {
                waiting: Box::new(move |zone: &zone::ZoneId| {
                    if zone.as_str() != "example-test" {
                        return 1;
                    }
                    let seen = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    usize::from(seen < 3)
                }),
                longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_secs(30)),
                close: Box::new({
                    let shut = Arc::clone(&shut);
                    move |_: &zone::ZoneId| {
                        shut.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }),
                open: Box::new({
                    let opened = Arc::clone(&opened);
                    move |_: &zone::ZoneId| {
                        opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }),
            }))
        }
    });
    let id = zone::ZoneId::new("example-test").unwrap();
    let started = std::time::Instant::now();
    let frozen = manager
        .freeze(
            &id,
            super::super::tests::id("freeze-waits"),
            operator(),
            300,
        )
        .unwrap();
    assert!(
        matches!(frozen, super::super::Freeze::Made(_)),
        "{frozen:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 4);
    // The queue was closed for the wait and opened after it.
    assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A second freeze answers the freeze that stands, as its journal reads. A queue that says
    // none at the first look is not asked again.
    let again = manager
        .freeze(
            &id,
            super::super::tests::id("freeze-again"),
            operator(),
            310,
        )
        .unwrap();
    assert!(
        matches!(again, super::super::Freeze::Already(_)),
        "{again:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 2);
    // A freeze that is refused at once, here of a stopped zone, closes no queue and asks none.
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(id.clone(), Arc::from("a damaged tail"));
    let error = manager
        .freeze(
            &id,
            super::super::tests::id("freeze-stopped"),
            operator(),
            320,
        )
        .expect_err("a stopped zone");
    assert!(error.to_string().contains("stopped"), "{error}");
    assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));

    let (_dir, manager, _live) = serving_with(|manager| {
        manager.with_updates_waiting(Box::new(Queue {
            waiting: Box::new(|_: &zone::ZoneId| 1),
            longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_millis(100)),
            close: Box::new(|_: &zone::ZoneId| {}),
            open: Box::new(|_: &zone::ZoneId| {}),
        }))
    });
    let started = std::time::Instant::now();
    let frozen = manager
        .freeze(
            &id,
            super::super::tests::id("freeze-bound"),
            operator(),
            300,
        )
        .unwrap();
    assert!(
        matches!(frozen, super::super::Freeze::Made(_)),
        "{frozen:?}"
    );
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(100),
        "{waited:?}"
    );
}

/// A keyed freeze or thaw that the manager refuses, a freeze that stands, and a thaw of a zone
/// that is not frozen are each recorded as failed under the id, so the key never applies
/// later. The same refusals without a key record nothing. Review found the keyed ones
/// recording nothing.
#[test]
fn a_keyed_freeze_or_thaw_keeps_its_refusal() {
    let (_dir, manager, _live) = serving();
    let zone = example_test();
    let failed = |name: &str| {
        let row = manager.control.get(&id(name)).unwrap().expect("a row");
        assert_eq!(row.state, CommandState::Failed, "{name}");
        row.problem.unwrap()
    };
    let thawed = manager
        .thaw_keyed(
            &zone,
            id("thaw-k"),
            operator(),
            300,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
    assert!(failed("thaw-k").contains("not frozen"));
    manager
        .freeze(&zone, id("freeze-1"), operator(), 310)
        .unwrap();
    let again = manager
        .freeze_keyed(&zone, id("freeze-k"), operator(), 320)
        .unwrap();
    assert!(
        matches!(again, super::super::Freeze::Already(_)),
        "{again:?}"
    );
    assert!(failed("freeze-k").contains("frozen already"));
    let plain = manager
        .freeze(&zone, id("freeze-p"), operator(), 330)
        .unwrap();
    assert!(
        matches!(plain, super::super::Freeze::Already(_)),
        "{plain:?}"
    );
    assert!(manager.control.get(&id("freeze-p")).unwrap().is_none());
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(zone.clone(), Arc::from("a damaged tail"));
    let error = manager
        .thaw_keyed(
            &zone,
            id("thaw-s"),
            operator(),
            340,
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a stopped zone");
    assert!(failed("thaw-s").contains("stopped"), "{error}");
    manager
        .freeze_keyed(&zone, id("freeze-s"), operator(), 350)
        .expect_err("a stopped zone");
    assert!(failed("freeze-s").contains("stopped"));
    manager
        .freeze(&zone, id("freeze-q"), operator(), 360)
        .expect_err("a stopped zone");
    assert!(manager.control.get(&id("freeze-q")).unwrap().is_none());
}

/// `refuse_on` records a refused key once, where its base runs, and that command never applies
/// later. A base that moved records nothing. A request without a key records nothing. A stale
/// `If-Match` is the answer, and a key records it as the refusal.
#[test]
fn refuse_on_records_a_refused_key_once_and_it_never_applies() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let rows = || manager.audit(0, 1000).unwrap().len();
    let command = super::super::tests::command("off-base", note());
    let error = manager
        .refuse_on(Some(&command), None, None, "no zone x", base - 1, 300)
        .expect_err("a base that moved");
    assert!(matches!(error, CommandError::Moved { .. }), "{error}");
    assert!(manager.control.get(&command.id).unwrap().is_none());
    manager
        .refuse_on(Some(&command), None, None, "no zone x", base, 310)
        .unwrap();
    let row = manager.control.get(&command.id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(row.problem.as_deref(), Some("no zone x"));
    let recorded = rows();
    let again = manager
        .refuse_on(Some(&command), None, None, "no zone x", base, 320)
        .expect_err("a repeat");
    assert!(
        matches!(again, CommandError::AlreadyFailed { .. }),
        "{again}"
    );
    for error in [
        manager.submit_on(command.clone(), base, false, 330),
        manager.submit(command.clone(), 340),
    ]
    .map(|outcome| outcome.expect_err("the refused key"))
    {
        assert!(
            matches!(error, CommandError::AlreadyFailed { .. }),
            "{error}"
        );
    }
    assert_eq!(rows(), recorded);
    assert_eq!(manager.generations.current().unwrap(), Some(base));
    manager
        .refuse_on(None, None, None, "no zone x", base, 350)
        .unwrap();
    assert_eq!(rows(), recorded);
    let stale = manager
        .refuse_on(
            None,
            None,
            Some(&super::super::tests::against(&manager, base - 1)),
            "no zone x",
            base,
            360,
        )
        .expect_err("a stale If-Match");
    assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
    assert_eq!(rows(), recorded);
    let keyed = super::super::tests::command("off-stale", note());
    let stale = manager
        .refuse_on(
            Some(&keyed),
            None,
            Some(&super::super::tests::against(&manager, base - 1)),
            "no zone x",
            base,
            370,
        )
        .expect_err("a stale If-Match with a key");
    assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
    let row = manager.control.get(&keyed.id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(manager.generations.current().unwrap(), Some(base));
}

/// A creation of a file that the configuration holds is [`CommandError::Exists`], and a
/// deletion of one that it does not hold is [`CommandError::Missing`], so a route that makes or
/// deletes a whole zone answers them as a zone that exists or that is not there.
#[test]
fn a_file_that_exists_or_is_missing_is_a_typed_refusal() {
    let (_dir, manager, _live) = serving();
    let exists = Payload::CreateFile {
        path: zone_file("example-test", "zone.toml"),
        content: String::from(
            "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
    };
    let error = manager
        .submit(super::super::tests::command("exists", exists), 300)
        .expect_err("the file exists");
    assert!(matches!(error, CommandError::Exists(_)), "{error}");
    let missing = Payload::DeleteFile {
        path: zone_file("nothing-here", "zone.toml"),
    };
    let error = manager
        .submit(super::super::tests::command("missing", missing), 310)
        .expect_err("the file is missing");
    assert!(matches!(error, CommandError::Missing(_)), "{error}");
}

/// A rollback that changes the files of a frozen zone is refused, because the projection leaves
/// them alone and the zone would serve files that its directory does not show. A rollback that
/// leaves them passes.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_past_an_edit_of_a_frozen_zone_is_refused() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    generation(&manager, "note", note(), 315);
    let edited = manager.generations.current().unwrap().unwrap();
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    let text = refused_edit(&manager, "back", Payload::Rollback { to: made });
    assert!(
        text.contains("zone static-test is frozen, and this rollback changes its files"),
        "{text}"
    );
    generation(
        &manager,
        "back-note",
        Payload::Rollback { to: edited - 1 },
        330,
    );

    // A record of the running revision that names another revision proves nothing about the
    // files that run, so a rollback over a frozen zone is refused.
    let running = manager.generations.current().unwrap().unwrap();
    let mut broken = manager.recorded_generation(running).unwrap().unwrap();
    broken.revision = 99;
    manager.control.stage_again_for_tests(
        &super::super::tests::id("back-note"),
        &broken.to_bytes().unwrap(),
    );
    let error = manager
        .submit(
            super::super::tests::command("blind", Payload::Rollback { to: made }),
            400,
        )
        .expect_err("a blind rollback over a frozen zone");
    assert!(error.to_string().contains("nothing proves"), "{error}");
    assert!(matches!(error, CommandError::Frozen(_)), "{error}");

    // A record whose bytes do not read at all proves nothing either, and the freeze comes
    // first rather than the error of the record.
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (
                b"not a generation".to_vec(),
                i64::try_from(running).unwrap(),
            ),
        )
        .unwrap();
    let error = manager
        .submit(
            super::super::tests::command("blind-bytes", Payload::Rollback { to: made }),
            410,
        )
        .expect_err("a rollback over a frozen zone with a record that does not read");
    assert!(matches!(error, CommandError::Frozen(_)), "{error}");
}

/// A rollback leaves the freeze of a zone as it was, whether the rollback is refused or passes:
/// the freeze is a transaction of the journal, and a rollback appends none. The journal keeps
/// its bytes. When the rows of a rollback land, this test holds them to the rule.
#[test]
fn a_rollback_leaves_a_frozen_zone_frozen() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    generation(&manager, "note", note(), 315);
    let edited = manager.generations.current().unwrap().unwrap();
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    let journal = std::fs::read(manager.journal_path(&id)).unwrap();
    let frozen = || matches!(manager.files_held(&id), super::super::Held::Frozen(_));
    assert!(frozen());

    let text = refused_edit(&manager, "back", Payload::Rollback { to: made });
    assert!(text.contains("is frozen"), "{text}");
    assert!(frozen(), "a refused rollback thawed the zone");
    assert_eq!(std::fs::read(manager.journal_path(&id)).unwrap(), journal);

    generation(
        &manager,
        "back-note",
        Payload::Rollback { to: edited - 1 },
        330,
    );
    let passed = manager.generations.current().unwrap().unwrap();
    assert!(passed > edited, "the rollback did not run");
    assert!(frozen(), "a rollback that passed thawed the zone");
    assert_eq!(std::fs::read(manager.journal_path(&id)).unwrap(), journal);
}

/// Before a replay, a journal that does not read says nothing of a freeze, so a command that
/// changes a file of its zone is refused with the reason.
#[test]
fn a_journal_that_does_not_say_whether_its_zone_is_frozen_refuses_an_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
    let text = refused_edit(
        &manager,
        "policy",
        super::super::tests::replace("zones/example-test/zone.toml", &policy),
    );
    assert!(
        text.contains("does not say whether the zone is frozen"),
        "{text}"
    );
}

/// The record of the running revision of `manager`, staged again under the command `name` as
/// revision 99, so it names another revision and says nothing of the files that run.
#[cfg(debug_assertions)]
fn blind_record(manager: &ConfigManager, name: &str) {
    let running = manager.generations.current().unwrap().unwrap();
    let mut broken = manager.recorded_generation(running).unwrap().unwrap();
    broken.revision = 99;
    manager
        .control
        .stage_again_for_tests(&super::super::tests::id(name), &broken.to_bytes().unwrap());
}

/// With no record of the running revision, a rollback is refused where the directory of the
/// running generation does not list, because a frozen zone can be among its zones, here one
/// that the target revision lacks.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_blind_rollback_is_refused_where_the_running_zones_do_not_list() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, manager, _live) = serving();
    generation(&manager, "note", note(), 150);
    let before = manager.generations.current().unwrap().unwrap();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    blind_record(&manager, "static-edit");
    let running = manager.generations.current().unwrap().unwrap();
    let zones = manager
        .generations
        .directory(running)
        .join(crate::zones::DIR);
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&zones, mode(0o000)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::read_dir(&zones).is_ok() {
        std::fs::set_permissions(&zones, mode(0o755)).unwrap();
        return;
    }
    let result = manager.submit(
        super::super::tests::command("blind", Payload::Rollback { to: before }),
        400,
    );
    std::fs::set_permissions(&zones, mode(0o755)).unwrap();
    let error = result.expect_err("nothing proves the rollback leaves the frozen zone");
    assert!(error.to_string().contains("does not list"), "{error}");
}

/// With no record of the running revision, a rollback counts only the zones of the running and
/// the target generation. A frozen journal of a zone that neither holds refuses nothing.
#[cfg(debug_assertions)]
#[test]
fn a_blind_rollback_passes_a_frozen_journal_of_no_zone_that_runs() {
    let (_dir, manager, _live) = serving();
    generation(&manager, "note", note(), 150);
    let before = manager.generations.current().unwrap().unwrap();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .freeze(
            &id,
            super::super::tests::id("freeze-static"),
            operator(),
            320,
        )
        .unwrap();
    // The frozen zone goes, by a path that the check would refuse, and its journal stays.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            generation(
                &manager,
                "gone",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: zone_file("static-test", "zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: zone_file("static-test", "records.zone"),
                    },
                ]),
                330,
            );
        });
    });
    blind_record(&manager, "gone");
    // A fresh process, which reads each journal itself, as the command line does.
    let dir = _dir;
    drop(manager);
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    assert!(matches!(
        manager.files_held(&id),
        super::super::Held::Frozen(_)
    ));
    generation(&manager, "blind", Payload::Rollback { to: before }, 400);
}

/// A path that leaves the directory of a zone, such as `zones/<id>/..`, names no file of the
/// zone, so the check reads no journal for it, and the check of the files refuses the path.
#[test]
fn a_path_out_of_a_zone_reads_no_journal() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    // A fresh process, which reads a journal for each zone that a command edits.
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    let revision = manager.generations.current().unwrap();
    let files = manager.files_of(revision.unwrap()).unwrap();
    let reads = crate::command::JOURNAL_READS.with(std::cell::Cell::get);
    let escape = super::super::tests::replace("zones/example-test/..", "x\n");
    manager.check_frozen(&escape, revision, &files).unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads
    );
    // The same check of a file of the zone reads its journal.
    let edit = super::super::tests::replace("zones/example-test/records.zone", "x\n");
    manager.check_frozen(&edit, revision, &files).unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads + 1
    );
    // The command is refused for its path.
    let error = manager
        .submit(super::super::tests::command("escape", escape), 300)
        .expect_err("the path is refused");
    assert!(!error.to_string().contains("frozen"), "{error}");
}

/// How a restore takes each frozen journal: a zone that the running revision holds, whose
/// journal reads whole, is held; a damaged frame after the freeze, a thaw that waits, and a
/// zone that the running revision does not hold are not.
#[test]
fn a_restore_holds_only_a_frozen_zone_that_a_thaw_takes() {
    use crate::journal::FrozenAtRestore;
    let (dir, manager, _live, frozen) = frozen_serving();
    assert_eq!(
        manager.frozen_at_restore().unwrap(),
        [(example_test(), FrozenAtRestore::Held(frozen))]
    );
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut damaged = bytes.clone();
    damaged.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &damaged).unwrap();
    assert_eq!(
        stopped(&dir).frozen_at_restore().unwrap(),
        [(example_test(), FrozenAtRestore::Damaged(frozen))]
    );
    std::fs::write(journal(&dir), &bytes).unwrap();

    // A thaw whose append failed waits for the start.
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    drop(manager);
    assert_eq!(
        stopped(&dir).frozen_at_restore().unwrap(),
        [(example_test(), FrozenAtRestore::Waiting(frozen))]
    );

    // A frozen zone that a generation deleted, by a path that the check refuses, leaves an
    // orphan journal.
    let (_dir, manager, _live, frozen) = frozen_serving();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            generation(
                &manager,
                "gone",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: zone_file("example-test", "zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: zone_file("example-test", "records.zone"),
                    },
                ]),
                450,
            );
        });
    });
    assert_eq!(
        manager.frozen_at_restore().unwrap(),
        [(example_test(), FrozenAtRestore::Orphan(frozen))]
    );
}

/// A thaw of a zone that cannot take one changes nothing: a zone that is not frozen is the
/// answer [`crate::Thaw::NotFrozen`], and records no command. An edit that does not read,
/// which names its line, an edit that turns the zone off, a directory with no `records.zone`,
/// and an id that the ledger holds already are refused before anything is written.
#[test]
fn a_thaw_of_a_zone_that_cannot_take_one_is_refused() {
    let (_dir, manager, _live) = serving();
    let thawed = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            300,
            crate::ThawSerial::AsWritten,
        )
        .expect("an answer");
    assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
    assert!(manager.command_of(&id("thaw-1")).unwrap().is_none());

    let cases: [(&str, &str, &str); 3] = [
        (
            "records.zone",
            "@ IN SOA not a record at all\n",
            "records.zone",
        ),
        (
            "zone.toml",
            "enabled = false\nname = \"example.test\"\n",
            "turns the zone off",
        ),
        ("records.zone", "", "no records.zone"),
    ];
    for (file, text, says) in cases {
        let (dir, manager, live, frozen) = frozen_serving();
        let path = dir.path().join("config/zones/example-test").join(file);
        match text {
            "" => std::fs::remove_file(&path).unwrap(),
            text => std::fs::write(&path, text).unwrap(),
        }
        let revision = manager.generations.current().unwrap();
        let error = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let error = manager
        .thaw(
            &example_test(),
            id("freeze-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");

    // What the freeze refuses, the thaw refuses: a zone held stopped, a zone whose last update
    // did not settle, and an unfinished command that a start settles first.
    let refuses = |manager: &ConfigManager, says: &str| {
        let error = manager
            .thaw(
                &example_test(),
                id("thaw-9"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
    };
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    refuses(&manager, "is stopped");
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager.set_head(
        &example_test(),
        Head::Unsettled {
            known: JournalPlace {
                journal: [1; 16],
                sequence: 0,
            },
        },
    );
    refuses(&manager, "did not settle");
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager
        .control
        .record_without_revision(
            &id("waiting"),
            &operator(),
            "an update",
            &["example-test"],
            390,
        )
        .unwrap();
    refuses(&manager, "a start settles it first");
}

/// A thaw whose transaction cannot be appended after the flip is committed all the same: the
/// zone is stopped with the reason, and every later generation of this process is refused
/// until a restart, which says so.
#[test]
fn a_thaw_that_cannot_be_appended_stops_the_zone_and_holds_back_generations() {
    let (dir, manager, live, frozen) = frozen_serving();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let applied = manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            400,
        )
        .unwrap();
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    let reason = example_served(&live).stopped().unwrap().to_string();
    assert!(reason.contains("the next start appends it"), "{reason}");
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Freeze
    );
    let refused = manager
        .submit(
            Command {
                id: id("later"),
                origin: operator(),
                revision: None,
                payload: note(),
            },
            500,
        )
        .expect_err("no generation after it");
    assert!(
        refused.to_string().contains("Restart the server"),
        "{refused}"
    );
}

/// A thaw takes a new apex with the records of the new name, because a frozen zone holds no
/// transaction past its base: the zone answers for the new name at the thaw.
#[test]
fn a_thaw_takes_a_new_apex_with_its_records() {
    let (dir, manager, live, frozen) = frozen_serving();
    let zone_dir = dir.path().join("config/zones/example-test");
    std::fs::write(
        zone_dir.join("zone.toml"),
        "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
    )
    .unwrap();
    std::fs::write(
        zone_dir.join("records.zone"),
        format!(
            "$TTL 300\n\
             @  IN SOA ns.other.test. admin.other.test. ( {} 3600 600 604800 300 )\n\
             @  IN NS  ns.other.test.\n\
             ns IN A   192.0.2.1\n",
            frozen.serial.plus(1)
        ),
    )
    .unwrap();
    manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let served = example_served(&live);
    assert_eq!(served.apex().to_string(), "other.test.");
    assert_eq!(served.frozen(), None);
}

/// A static zone with an `$INCLUDE` freezes and thaws: an unrelated command during the freeze
/// passes, the thaw serves the edited include, and the zone stays static.
#[test]
fn a_static_zone_with_an_include_freezes_and_thaws() {
    let (dir, manager, live) = serving();
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
        content: content.into(),
    };
    let records = |serial: u32| {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.inc.test.\n\
             $INCLUDE extra.zone\n"
        )
    };
    generation(
        &manager,
        "add-inc",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"inc.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records(1)),
            file("extra.zone", "ns IN A 192.0.2.1\n"),
        ]),
        150,
    );
    let inc = zone::ZoneId::new("inc-test").unwrap();
    manager
        .freeze(&inc, id("freeze-inc"), operator(), 200)
        .unwrap();
    generation(&manager, "note", note(), 210);
    let root = dir.path().join("config/zones/inc-test");
    std::fs::write(root.join("records.zone"), records(2)).unwrap();
    std::fs::write(
        root.join("extra.zone"),
        "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
    )
    .unwrap();
    manager
        .thaw(
            &inc,
            id("thaw-inc"),
            operator(),
            300,
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &inc)
        .unwrap()
        .clone();
    let added = dns_proto::Name::from_text("added.inc.test").unwrap();
    assert!(served.holds().any(|record| record.name == added));
    assert!(served.policy().is_none(), "still static");
    assert_eq!(served.frozen(), None);
}

/// Each mark rebuilds one state. Freeze, edit, thaw, update and checkpoint, then roll back:
/// to the generation of the freeze, the zone holds the records before the edit, and to the
/// generation of the thaw, the records after it.
#[test]
fn each_mark_rebuilds_one_state() {
    let (dir, manager, live, frozen) = frozen_serving();
    let at_freeze = manager.generations.current().unwrap().unwrap();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let super::super::Thaw::Made(thawed) = manager
        .thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    let thawed = thawed.revision;
    manager
        .submit_update(command("u-after", add("after", 7)), 410)
        .unwrap();
    assert!(matches!(
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 420)
            .unwrap(),
        super::super::Checkpointed::Made(_)
    ));
    generation(
        &manager,
        "back-to-freeze",
        Payload::Rollback { to: at_freeze },
        500,
    );
    assert!(!holds_new(&live), "the records before the edit");
    generation(
        &manager,
        "back-to-thaw",
        Payload::Rollback { to: thawed },
        510,
    );
    assert!(holds_new(&live), "the records after the edit");
}

/// The manager of `dir` opened again as a start opens it: recovered, with what the recovery
/// did, then replayed and published.
fn started(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>, super::super::Recovered) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let recovered = manager.recover(190).unwrap();
    replay_start(&manager, &live);
    (manager, live, recovered)
}

/// A thaw whose generation is active and whose append failed, so its journal ends in its
/// freeze, as a crash between the flip and the append leaves it.
pub(in crate::command) fn thaw_not_appended() -> (tempfile::TempDir, zone::journal::Frozen) {
    let (dir, manager, _live, frozen) = frozen_serving();
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            400,
        )
        .unwrap();
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Freeze
    );
    (dir, frozen)
}

/// The hold of a thaw that waits is read from the running generation and the journal, not from
/// the memory of the process that made it. A manager opened again without its recovery, as the
/// command line opens one, and a manager whose recovery could not append the thaw, refuse every
/// change of the configuration, and a freeze and a thaw of the zone, so the record that holds
/// the thaw stays the one that runs. A start that appends it lets them through, and the zone
/// serves thawed.
#[test]
fn a_thaw_that_waits_holds_back_every_change_in_every_process() {
    let (dir, _frozen) = thaw_not_appended();
    let held_back = |manager: &ConfigManager, now: i64| {
        let error = manager
            .submit(super::super::tests::command("later", note()), now)
            .expect_err("a thaw waits");
        assert!(error.to_string().contains("waits for the start"), "{error}");
    };
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    held_back(&manager, 500);
    let error = manager
        .freeze(&example_test(), id("freeze-2"), operator(), 510)
        .expect_err("a thaw waits");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    let error = manager
        .thaw(
            &example_test(),
            id("thaw-2"),
            operator(),
            520,
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a thaw waits");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    drop(manager);

    // The recovery tries the thaw twice: before the commands without a revision, and after
    // its loop. Neither appends it here.
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    super::super::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
    super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    assert!(manager.recover(530).unwrap().thawed.is_empty());
    held_back(&manager, 540);
    drop(manager);

    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(holds_new(&live));
    manager
        .submit(super::super::tests::command("later", note()), 600)
        .expect("the thaw is in the journal");
}

/// A thaw that the last run committed and did not append is in the journal before the recovery
/// scans the journals for the commands that wait. The scan counts the marks of the running
/// generation, and the head of a thaw generation is the thaw. So a scan before the append read
/// the journal of the zone as lost, and kept a command of that zone at `received` for one more
/// start. Now the same start decides it: no journal holds it, so it is discarded.
#[test]
fn the_recovery_appends_a_waiting_thaw_before_it_scans() {
    let (dir, _frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 450)
        .unwrap();
    let recovered = manager.recover(500).unwrap();
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(recovered.waiting.is_empty(), "{recovered:?}");
    assert_eq!(recovered.discarded, [id("u1")]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// Where the read of the running generation before the scan fails for a moment, the thaw goes
/// into the journal after the loop all the same, when the generation reads again. The update of
/// the zone then waits for the next start, as before this order, and the zone serves thawed.
/// Review found the second try skipped.
#[test]
fn a_failed_read_before_the_scan_does_not_skip_the_thaw() {
    let (dir, _frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 450)
        .unwrap();
    super::super::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
    let recovered = manager.recover(500).unwrap();
    super::super::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(false));
    assert_eq!(recovered.thawed, [example_test()], "{recovered:?}");
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// A thaw that the last run left staged, before the flip of its generation, is activated by the
/// recovery and appended in the same start, before the scan of the commands that wait. Every
/// command with a revision comes first in the list of the recovery, so the generation that the
/// scan reads is the thaw's. An update of the zone with no transaction is then decided, and
/// discarded, in that start.
#[test]
fn a_thaw_left_staged_is_appended_before_the_scan() {
    let (dir, manager, _live, frozen) = frozen_serving();
    super::super::CRASH_BEFORE.with(|crash| crash.set(Some(super::super::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            400,
        )
    }));
    super::super::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the thaw crashed before its flip");
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let row = manager.control.get(&id("thaw-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Staged);
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 450)
        .unwrap();
    let recovered = manager.recover(500).unwrap();
    assert_eq!(recovered.finished, [id("thaw-1")], "{recovered:?}");
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(recovered.waiting.is_empty(), "{recovered:?}");
    assert_eq!(recovered.discarded, [id("u1")]);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// A cut of the zone that keeps the thaw holds it under the id of the cut, which the ledger
/// links to the journal of the thaw: the wait ends, and a change of the configuration goes
/// through.
#[test]
fn a_cut_that_keeps_the_thaw_ends_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let (manager, _live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    drop(manager);
    let mut damaged = std::fs::read(journal(&dir)).unwrap();
    let mut frame = Vec::new();
    Transaction::freeze(frozen.sequence + 2, Serial::new(1), 1, [7; 16])
        .write(&mut frame)
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    damaged.extend_from_slice(&frame);
    std::fs::write(journal(&dir), &damaged).unwrap();
    assert!(matches!(
        cut_at(&dir, Some(frozen.sequence + 1), "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        reading.transactions.last().unwrap().0,
        thaw_of(frozen, frozen.serial.plus(1).value()).transaction(),
        "the cut keeps the thaw"
    );
    let manager = stopped(&dir);
    assert_eq!(manager.waiting_thaw().unwrap(), None);
    manager
        .submit(super::super::tests::command("later", note()), 600)
        .expect("the wait ends");
}

/// A journal put in place of the journal of a thaw that waits, which the ledger does not link,
/// keeps the wait: no start appends the thaw to it. A remake of the zone makes a journal that
/// the ledger records, and it takes the frozen journal, because the running generation thaws
/// the zone: the wait ends, and a change of the configuration goes through.
#[test]
fn a_remake_of_a_swapped_journal_ends_the_wait() {
    let (dir, _frozen) = thaw_not_appended();
    super::super::thaw::replace_journal_for_a_test(&journal(&dir));
    let (manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());
    let error = manager
        .submit(super::super::tests::command("later", note()), 500)
        .expect_err("a swap alone keeps the wait");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap() else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        summary: "zone journal remake example-test",
        now: 550,
    };
    manager.make_remake(remake, &command).unwrap();
    assert_eq!(manager.waiting_thaw().unwrap(), None);
    manager
        .submit(super::super::tests::command("later", note()), 600)
        .expect("the remake ends the wait");
}

/// The journal of `dir` written again with the id `id` and the replacement `replacement` in its
/// header, and the same transactions, with `serial` as the serial of its last freeze where
/// given.
fn rewrite_journal(
    dir: &tempfile::TempDir,
    id: [u8; 16],
    replacement: Option<zone::journal::Replacement>,
    serial: Option<u32>,
) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let mut out = Vec::new();
    Header {
        id: zone::journal::JournalId::new(id),
        replacement,
        ..reading.header
    }
    .write(&mut out);
    let last = reading.transactions.len() - 1;
    for (at, (transaction, _)) in reading.transactions.iter().enumerate() {
        let mut transaction = transaction.clone();
        if at == last
            && let Some(serial) = serial
        {
            transaction.serial_before = Serial::new(serial);
            transaction.serial_after = Serial::new(serial);
        }
        transaction.write(&mut out).unwrap();
    }
    std::fs::write(journal(dir), out).unwrap();
}

/// A journal whose header alone claims to be a cut of the journal of the thaw, which the ledger
/// does not record, keeps the wait: only a path that the ledger records ends it.
#[test]
fn a_link_that_only_the_header_claims_keeps_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let origin = zone::journal::read(&std::fs::read(journal(&dir)).unwrap())
        .unwrap()
        .header
        .id;
    rewrite_journal(
        &dir,
        [0x66; 16],
        Some(zone::journal::Replacement::Cut {
            at: frozen.sequence,
            from: origin,
        }),
        None,
    );
    let manager = stopped(&dir);
    assert!(manager.waiting_thaw().unwrap().is_some());
    let error = manager
        .submit(super::super::tests::command("later", note()), 600)
        .expect_err("a header alone keeps the wait");
    assert!(error.to_string().contains("waits for the start"), "{error}");
}

/// A journal of the zone that the ledger records as a cut since the thaw, and that a later
/// recorded journal replaces, is no current journal: put back in place, it keeps the wait.
#[test]
fn a_replaced_journal_put_back_keeps_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let manager = stopped(&dir);
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let origin = reading.header.id.octets();
    let revision = manager.generations.current().unwrap().unwrap();
    let (cut, later) = ([0x77; 16], [0x78; 16]);
    manager
        .control
        .record_replacement(
            cut,
            "example-test",
            reading.header.base,
            reading.header.base_checksum,
            revision,
            state::Replacement::Cut {
                from: origin,
                at: frozen.sequence,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    rewrite_journal(
        &dir,
        cut,
        Some(zone::journal::Replacement::Cut {
            at: frozen.sequence,
            from: reading.header.id,
        }),
        None,
    );
    assert!(
        manager.waiting_thaw().unwrap().is_none(),
        "the cut ends the wait"
    );
    manager
        .control
        .record_replacement(
            later,
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Remake { from: Some(cut) },
            state::FreezeRead::Unread,
        )
        .unwrap();
    assert!(
        manager.waiting_thaw().unwrap().is_some(),
        "the cut put back is no current journal"
    );
}

/// A remake of a journal that ends in another freeze than the one that the waiting thaw
/// follows is refused: it would drop a freeze that no thaw follows.
#[test]
fn a_remake_of_a_journal_that_ends_in_another_freeze_is_refused() {
    let (dir, frozen) = thaw_not_appended();
    rewrite_journal(&dir, [0x55; 16], None, Some(frozen.serial.plus(3).value()));
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let error = stopped(&dir)
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("another freeze takes no remake");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
}

/// The start finishes a thaw whose generation is active and whose transaction is missing: it
/// appends the thaw before the replay, and the zone serves thawed. A start after that finds the
/// thaw in the journal and leaves it.
#[test]
fn the_start_appends_a_thaw_that_its_journal_lacks() {
    let (dir, frozen) = thaw_not_appended();
    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert_eq!(
        *journal_of(&dir).last().unwrap(),
        thaw_of(frozen, frozen.serial.plus(1).value()).transaction()
    );
    let served = example_served(&live);
    assert!(served.stopped().is_none() && served.frozen().is_none());
    assert!(holds_new(&live));
    manager
        .submit_update(command("u-after", add("after", 7)), 500)
        .expect("a thawed zone takes an update");
    drop(manager);
    let (_manager, _live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
}

/// A torn frame after the freeze is the torn append of the thaw: the start cuts it, then
/// appends the thaw.
#[test]
fn the_start_cuts_a_torn_thaw_and_appends_it() {
    let (dir, frozen) = thaw_not_appended();
    let mut frame = Vec::new();
    thaw_of(frozen, frozen.serial.plus(1).value())
        .transaction()
        .write(&mut frame)
        .unwrap();
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&frame[..frame.len() / 2]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (_manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(holds_new(&live));
    assert!(example_served(&live).stopped().is_none());
}

/// A journal that does not wait for the thaw of the generation is left to the replay, which
/// stops the zone: one that ends in another thaw of the freeze, and one past whose freeze the
/// ledger knows a transaction.
#[cfg(debug_assertions)]
#[test]
fn the_start_leaves_a_journal_that_does_not_wait_for_the_thaw() {
    let (dir, frozen) = thaw_not_appended();
    let other = crate::generation::ThawRecord {
        time: 1,
        ..thaw_of(frozen, frozen.serial.plus(1).value())
    };
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    append_marks(&dir, &manager, &[other.transaction()]);
    drop(manager);
    let (_manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());

    // A journal past whose freeze the ledger knows a transaction lost it, and takes no thaw.
    let (dir, frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    manager
        .control
        .record_highest(state::JournalPlace {
            journal: reading.header.id.octets(),
            sequence: frozen.sequence + 1,
        })
        .unwrap();
    drop(manager);
    let (_manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());
}

/// A crash after the stage of the generation of a thaw and before its flip: the start activates
/// the staged generation, then appends the thaw, and the zone serves thawed. A crash before the
/// stage leaves the zone frozen.
#[cfg(debug_assertions)]
#[test]
fn the_start_finishes_a_staged_thaw() {
    let (dir, manager, _live, frozen) = frozen_serving();
    // Before the stage: nothing but the edit in the config root.
    std::fs::write(
        dir.path().join("config/zones/example-test/records.zone"),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    drop(manager);
    let (manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert_eq!(example_served(&live).frozen(), Some(frozen));

    // Staged, recorded as staged, and the pointer not moved.
    let thaw = thaw_of(frozen, frozen.serial.plus(1).value());
    let current = manager.generations.current().unwrap().unwrap();
    let mut files = manager.current_files(Some(current)).unwrap();
    files.insert(
        std::path::PathBuf::from("zones/example-test/records.zone"),
        (
            records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n").into_bytes(),
            crate::generation::Scope::Shared,
        ),
    );
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let mark = thaw.mark(reading.header.id.octets()).unwrap();
    let mut marks = marks_of(&manager, current);
    marks.unmarked.retain(|zone| zone != "example-test");
    marks.zones.retain(|marks| marks.zone != "example-test");
    marks.zones.push(crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark,
        head: mark,
    });
    marks.thaws = vec![thaw.clone()];
    let state::Outcome::Recorded(revision) = manager
        .control
        .record(&id("thaw-staged"), &operator(), "thaw", 450)
        .unwrap()
    else {
        panic!("recorded");
    };
    let staged = manager
        .generations
        .stage_with_marks(revision, Some(current), &files, Vec::new(), marks)
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .stage_again_for_tests(&id("thaw-staged"), &generation.to_bytes().unwrap());
    drop(manager);
    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.finished, [id("thaw-staged")]);
    assert_eq!(recovered.thawed, [example_test()]);
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
    assert!(holds_new(&live));
    assert_eq!(example_served(&live).frozen(), None);
}

/// A freeze after updates checkpoints the zone, so its files hold the updates, then appends a
/// freeze at the serial of the zone and publishes the zone frozen. A start reads it frozen.
#[test]
fn a_freeze_checkpoints_appends_and_publishes() {
    let (dir, manager, live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    let serial = last_serial(&dir);
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        frozen,
        zone::journal::Frozen {
            sequence: 4,
            serial: Serial::new(serial),
            since: 300
        }
    );
    let (marks, _) = running_record(&manager);
    let marks = marks
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(
        (marks.base.sequence, marks.head.sequence),
        (3, 3),
        "the checkpoint holds the updates"
    );
    let last = journal_of(&dir).pop().unwrap();
    assert_eq!(
        last,
        Transaction::freeze(4, Serial::new(serial), 300, last.command)
    );
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    assert!(serves(&live, "h2"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    assert!(serves(&live, "h2"));
}

/// A static zone, with no journal, needs no checkpoint and gets none: its freeze makes the
/// first journal of the zone, which holds the freeze alone. A second freeze answers the first,
/// and writes nothing.
#[test]
fn a_freeze_of_a_static_zone_makes_its_journal_and_a_second_answers_the_first() {
    let (dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap();
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    let transactions = journal_of(&dir);
    assert_eq!(transactions.len(), 1);
    assert_eq!(transactions[0].kind, Kind::Freeze);
    assert_eq!(frozen.serial, 1, "the serial of the file");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    assert_eq!(
        manager
            .freeze(&example_test(), id("freeze-2"), operator(), 310)
            .unwrap(),
        super::super::Freeze::Already(frozen)
    );
    assert_eq!(
        std::fs::read(journal(&dir)).unwrap(),
        bytes,
        "nothing written"
    );
}

/// A freeze is refused, before it writes anything, where this process holds the zone stopped,
/// where its last update did not settle, where the revision holds no such zone, and where its
/// configuration turns it off. Each refusal says why, and leaves no row and no journal.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_of_a_zone_that_cannot_take_one_is_refused() {
    let refused =
        |manager: &ConfigManager, dir: &tempfile::TempDir, zone: &zone::ZoneId, why: &str| {
            let error = manager
                .freeze(zone, id("freeze"), operator(), 300)
                .expect_err("the freeze is refused");
            assert!(error.to_string().contains("takes no freeze"), "{error}");
            assert!(error.to_string().contains(why), "{error}");
            assert!(
                manager.control.get(&id("freeze")).unwrap().is_none(),
                "no row"
            );
            let journal = dir
                .path()
                .join("state")
                .join(crate::zones::DIR)
                .join(zone.as_str())
                .join(FILE);
            assert!(!journal.exists(), "no journal written");
        };
    let (dir, manager, _live) = serving();
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    refused(&manager, &dir, &example_test(), "stopped");

    let (dir, manager, _live) = serving();
    manager.set_head(
        &example_test(),
        Head::Unsettled {
            known: JournalPlace {
                journal: [1; 16],
                sequence: 0,
            },
        },
    );
    refused(&manager, &dir, &example_test(), "did not settle");

    let (dir, manager, _live) = serving();
    refused(
        &manager,
        &dir,
        &zone::ZoneId::new("other-test").unwrap(),
        "holds no such zone",
    );

    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "off",
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            &format!("enabled = false\n{ZONE_META}"),
        ),
        150,
    );
    refused(&manager, &dir, &example_test(), "turns it off");

    // An unfinished command of a revision, and an unfinished update of the zone, which a start
    // settles first.
    let (dir, manager, _live) = serving();
    manager
        .control
        .record(&id("staged"), &ChangeOrigin::Filesystem, "an edit", 290)
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
    let (dir, manager, _live) = serving();
    manager
        .control
        .record_without_revision(
            &id("waiting"),
            &operator(),
            "an update",
            &["example-test"],
            290,
        )
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
    // A row from before the ledger named the zones of a command names none, and waits for
    // every zone.
    let (dir, manager, _live) = serving();
    manager
        .control
        .record_without_revision(&id("old"), &operator(), "an update", &["other-test"], 290)
        .unwrap();
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM command_zones", [])
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
}

/// A freeze where the live snapshot serves another revision than the one running is refused:
/// a start or a generation settles the two first.
#[test]
fn a_freeze_under_a_live_snapshot_of_another_revision_is_refused() {
    let (dir, manager, live) = serving();
    let mut other = (*live.snapshot()).clone();
    other.revision += 100;
    live.publish(other);
    let error = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("two revisions");
    assert!(error.to_string().contains("settles them first"), "{error}");
    assert!(!journal(&dir).exists());
}

/// A zone at its files, which the revision lists because nothing says which updates they hold,
/// takes no freeze: the checkpoint of a freeze would bind the journal to files that lack its
/// update. The files and the journal stay as they were.
#[test]
fn a_freeze_of_a_zone_at_its_files_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"], "listed");
    let revision = manager.generations.current().unwrap();
    let journal_bytes = std::fs::read(journal(&dir)).unwrap();
    let error = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a zone at its files takes no freeze");
    assert!(error.to_string().contains("serves its files"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
    assert!(manager.control.get(&id("freeze-1")).unwrap().is_none());
}

/// A zone whose journal in place is missing, and not lost, serves its files, so the
/// journal was made again with no update yet. The refusal of its freeze names the way out, and
/// not a remake, which refuses such a zone: one update first, then the freeze. The way out
/// works: an RFC 2136 update makes the journal again, and the freeze lands. Breaks: name the
/// remake again, and the words differ; refuse the freeze after the update, and it fails.
#[test]
fn a_freeze_of_a_zone_whose_journal_is_missing_names_the_first_update() {
    let (dir, manager, _live) = serving();
    let gone = missing_in_place(&dir, &manager);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    let refused = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.ends_with(
            "zone example-test takes no freeze: it serves its files, because the journal is \
             missing, and the next update makes it again. A freeze would bind its journal to \
             files that may lack its updates. Make one update of the zone first, a change of \
             its records through POST /api/zones/example-test/records or an RFC 2136 update \
             that its update policy allows, which makes its journal again. Then freeze the \
             zone"
        ),
        "{refused}"
    );
    // The way that the refusal named before goes nowhere: a remake refuses the zone.
    let remake = manager
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a remake of a zone that serves its files")
        .to_string();
    assert!(
        remake.contains("the start does not stop it for its journal"),
        "{remake}"
    );
    assert!(!journal(&dir).exists(), "nothing made the journal");

    manager
        .submit_update(command("u1", add("a", 1)), 310)
        .unwrap();
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::zones::DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake { from: Some(gone) }),
        "the update makes the journal again as a remake"
    );
    assert!(matches!(
        manager.freeze(&example_test(), id("freeze-2"), operator(), 320),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A zone whose journal the ledger does not say was made while the revision was served takes no
/// update, so the refusal of its freeze names the remake, which makes the journal again, and
/// not the record route. The way out works: the remake, then the freeze. Break: name the update
/// for every reason that is not a listed zone, as before.
#[test]
fn a_freeze_of_a_journal_not_made_while_served_names_the_remake() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("made while"), "control");
    let refused = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.contains("`tadoru zone journal remake example-test` makes its journal again"),
        "{refused}"
    );
    assert!(!refused.contains("/records"), "{refused}");
    assert!(
        manager
            .submit_update(command("u2", add("b", 2)), 310)
            .is_err(),
        "control: the zone takes no update"
    );
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap() else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let remade = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        summary: "zone journal remake example-test",
        now: 320,
    };
    manager.make_remake(remake, &remade).unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(matches!(
        manager.freeze(&example_test(), id("freeze-2"), operator(), 330),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A zone that the revision lists as unmarked, whose journal is then missing, has no anchor, so
/// no update makes the journal again, and the checkpoint refuses a zone with no journal: the
/// refusal of its freeze names the remake and not the checkpoint. The way out works: the
/// remake, then the freeze. Break: name the checkpoint for every listed zone, as before.
#[test]
fn a_freeze_of_a_listed_zone_whose_journal_is_missing_names_the_remake() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"], "listed");
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let refused = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.contains("the journal is missing, and the revision lists the zone as unmarked"),
        "{refused}"
    );
    assert!(
        refused.contains("`tadoru zone journal remake example-test` makes its journal again"),
        "{refused}"
    );
    assert!(!refused.contains("zone checkpoint"), "{refused}");
    let checkpoint = manager
        .checkpoint(&example_test(), operator(), 305)
        .map(drop)
        .expect_err("control: a checkpoint refuses a zone with no journal")
        .to_string();
    assert!(checkpoint.contains("has no journal"), "{checkpoint}");
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap() else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let remade = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        summary: "zone journal remake example-test",
        now: 310,
    };
    manager.make_remake(remake, &remade).unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(matches!(
        manager.freeze(&example_test(), id("freeze-2"), operator(), 320),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A freeze frame at the end of the journal of `example-test` in `dir`, at the serial of its
/// last transaction, as a freeze of another process left it.
fn append_freeze_by_hand(dir: &tempfile::TempDir) {
    let serial = last_serial(dir);
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut opened, reading) = Journal::open(&zones, &example_test()).unwrap();
    opened
        .append(&Transaction::freeze(
            reading.sequence() + 1,
            Serial::new(serial),
            250,
            [9; 16],
        ))
        .unwrap();
}

/// The way out of a frozen zone that serves its files: the refusal names the thaw and not
/// `not_named`, the thaw lands, and then the freeze lands.
fn thaw_then_freeze(manager: &ConfigManager, not_named: &str) {
    let refused = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.contains("which stands, so thaw the zone first: `tadoru zone thaw example-test`"),
        "{refused}"
    );
    assert!(!refused.contains(not_named), "{refused}");
    assert!(matches!(
        manager.thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            310,
            crate::ThawSerial::AsWritten,
        ),
        Ok(crate::command::Thaw::Made(_))
    ));
    assert!(matches!(
        manager.freeze(&example_test(), id("freeze-2"), operator(), 320),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A listed zone whose journal ends in a freeze that stands takes no checkpoint, so the refusal
/// of its freeze names the thaw first, and not the checkpoint; the thaw, then the freeze, land.
/// Break: name the checkpoint for a frozen listed zone, as before.
#[test]
fn a_freeze_of_a_frozen_listed_zone_names_the_thaw() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    append_freeze_by_hand(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("unmarked"), "control");
    let checkpoint = manager
        .checkpoint(&example_test(), operator(), 305)
        .map(drop)
        .expect_err("control: a frozen zone takes no checkpoint")
        .to_string();
    assert!(checkpoint.contains("frozen"), "{checkpoint}");
    thaw_then_freeze(&manager, "zone checkpoint");
}

/// A zone whose journal the ledger does not say was made while the revision was served, and
/// that ends in a freeze that stands, takes no remake, so the refusal of its freeze names the
/// thaw first, and not the remake; the thaw, then the freeze, land. Break: name the remake for
/// a frozen journal, as before.
#[test]
fn a_freeze_of_a_frozen_journal_not_made_while_served_names_the_thaw() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    append_freeze_by_hand(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("made while"), "control");
    let remake = manager
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("control: a remake drops the freeze")
        .to_string();
    assert!(remake.contains("would drop it"), "{remake}");
    thaw_then_freeze(&manager, "journal remake");
}

/// An empty journal of zone `example-test` that the ledger records in place, as an earlier
/// start left it, then gone from the disk. The next start serves the files of the zone. Gives
/// the id of the journal that went.
pub(in crate::command) fn missing_in_place(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
) -> zone::journal::JournalId {
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager.control.record_in_place(header.id.octets()).unwrap();
    std::fs::remove_file(journal(dir)).unwrap();
    header.id
}

/// A journal that ends in a freeze answers that freeze only where the next start would serve
/// it so: a zone that the revision no longer holds, a zone turned off, and a freeze at a serial
/// that is not the serial of the zone are refused.
#[cfg(debug_assertions)]
#[test]
fn a_standing_freeze_is_answered_only_as_the_start_reads_it() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial + 5),
            1_791_374_400,
            [6; 16],
        )],
    );
    let error = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("the freeze is at another serial");
    assert!(error.to_string().contains("stops it"), "{error}");

    let (dir, manager, _live) = serving();
    manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap();
    generation(
        &manager,
        "off",
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            &format!("enabled = false\n{ZONE_META}"),
        ),
        310,
    );
    let error = manager
        .freeze(&example_test(), id("freeze-2"), operator(), 320)
        .expect_err("a zone turned off");
    assert!(error.to_string().contains("turns it off"), "{error}");
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        330,
    );
    assert!(journal(&dir).exists(), "the journal is kept");
    let error = manager
        .freeze(&example_test(), id("freeze-3"), operator(), 340)
        .expect_err("a zone that is gone");
    assert!(error.to_string().contains("holds no such zone"), "{error}");
}

/// A freeze run again after a crash that left its checkpoint finds nothing past the base, and
/// appends. The same command run twice is refused the second time, and writes nothing.
#[test]
fn a_freeze_after_its_checkpoint_appends_and_a_repeated_id_writes_nothing() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 250)
            .unwrap(),
        super::super::Checkpointed::Made(_)
    ));
    let revision = manager.generations.current().unwrap();
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no second checkpoint"
    );
    assert_eq!(frozen.sequence, 2);

    let (dir2, manager, _live) = serving();
    manager
        .control
        .record_without_revision(&id("freeze-1"), &operator(), "done", &["example-test"], 290)
        .unwrap();
    manager
        .control
        .set_state(&id("freeze-1"), CommandState::Activated, None, 290)
        .unwrap();
    let error = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");
    assert!(!journal(&dir2).exists(), "nothing written");
    drop(dir);

    // Where the zone needs a checkpoint, a repeated id is refused before it, so it makes no
    // revision either.
    let (dir3, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager
        .control
        .record_without_revision(&id("freeze-1"), &operator(), "done", &["example-test"], 290)
        .unwrap();
    manager
        .control
        .set_state(&id("freeze-1"), CommandState::Activated, None, 290)
        .unwrap();
    let revision = manager.generations.current().unwrap();
    let bytes = std::fs::read(journal(&dir3)).unwrap();
    let error = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    assert_eq!(std::fs::read(journal(&dir3)).unwrap(), bytes);
}

/// A zones hook that panics after the freeze is on the disk leaves the zone unsettled, so the
/// next update meets the unsettled zone and not a thawed one.
#[test]
fn a_freeze_whose_publish_panics_leaves_the_zone_unsettled() {
    let (_dir, manager, _live) = serving();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let manager = manager.with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a zones hook that panics once");
        }
    }));
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let froze = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.freeze(&example_test(), id("freeze-1"), operator(), 300)
    }));
    assert!(froze.is_err());
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::Unsettled { .. })
    ));
    // The files of the zone wait, by the map that this process reads after its replay.
    assert!(
        manager
            .frozen_read
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(matches!(
        manager.files_held(&example_test()),
        super::super::Held::Frozen(_)
    ));
    assert!(
        manager
            .submit_update(command("u1", add("a", 1)), 310)
            .is_err()
    );
}

/// A freeze whose row the ledger does not finish is made and served all the same, as an update
/// is: the ledger takes its place alone, and the next start finishes the row.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_whose_row_the_ledger_does_not_finish_is_witnessed_by_its_place() {
    let (dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    let super::super::Freeze::Made(frozen) = manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the freeze set a head");
    };
    assert_eq!(
        manager.control.highest_sequence(place.journal).unwrap(),
        Some(place.sequence)
    );
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    // And a generation after the restart keeps the first freeze of a static zone.
    generation(&manager, "note", note(), 400);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
}

/// A remake and a cut of a frozen journal are refused, because each would drop the freeze and
/// thaw the zone without a thaw: a listed zone at its files, which a remake takes, and a damaged
/// journal, which a cut takes. The journal stays byte for byte. A frozen zone whose journal goes
/// missing makes no journal again at an update either.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_journal_takes_no_remake_and_no_cut() {
    // A listed zone whose journal ends in a freeze, at its files.
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut made =
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    let mut change = Transaction::freeze(1, Serial::new(1), 1, [5; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(2);
    made.append(&change).unwrap();
    made.append(&Transaction::freeze(
        2,
        Serial::new(2),
        1_791_374_400,
        [6; 16],
    ))
    .unwrap();
    drop(made);
    let rename = |from: &str, to: &str| {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("journal_highest", "journal_highest_gone");
    generation_of_files(&manager, "note", note(), 250);
    rename("journal_highest_gone", "journal_highest");
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let error = stopped(&dir)
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a frozen journal takes no remake");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

    // A damaged frame after the freeze, which the start stops for, and a cut before it.
    let mut damaged = bytes.clone();
    let mut frame = Vec::new();
    Transaction::freeze(3, Serial::new(2), 1, [7; 16])
        .write(&mut frame)
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    damaged.extend_from_slice(&frame);
    std::fs::write(journal(&dir), &damaged).unwrap();
    let error = stopped(&dir)
        .decide_cut(&example_test(), Some(1))
        .map(drop)
        .expect_err("a frozen journal takes no cut");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);

    // A missing journal of a frozen zone is not made again by an update.
    let (dir, manager, _live) = serving();
    manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    assert!(
        manager
            .submit_update(command("u1", add("a", 1)), 310)
            .is_err()
    );
    assert!(!journal(&dir).exists(), "no journal made again");
}

/// The ledger records the place of the freeze, as it records the place of an update, so a
/// journal of a frozen zone that goes missing reads as lost, and the start stops the zone.
#[test]
fn a_lost_journal_of_a_frozen_zone_stops_it() {
    let (dir, manager, _live) = serving();
    manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("lost")),
        "{:?}",
        replayed.stopped
    );
}

/// A frozen zone refuses an update with REFUSED, and its journal takes nothing, and it refuses
/// a checkpoint by hand, so its files wait for the edit and the thaw.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_refuses_an_update_and_a_checkpoint_by_hand() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let refused = manager
        .submit_update(command("u-late", add("late", 9)), 310)
        .expect_err("a frozen zone takes no update");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(refused.to_string().contains("frozen"), "{refused}");
    assert_eq!(
        std::fs::read(journal(&dir)).unwrap(),
        bytes,
        "nothing appended"
    );

    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    let error = manager
        .checkpoint(&example_test(), crate::command::tests::by_hand(), 400)
        .expect_err("a frozen zone takes no checkpoint by hand");
    assert!(error.to_string().contains("frozen"), "{error}");
}

/// A listed zone with no anchor takes no trigger, at the start or after: it is checkpointed by
/// hand. A listed zone with the anchor of a remake under its revision takes updates, and keeps
/// its trigger. The gauge `dns_journal_transactions` counts the second and not the first.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_takes_a_trigger_only_with_an_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut made =
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    for sequence in 1..=3 {
        made.append(&Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: [5; 16],
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    }
    drop(made);
    let rename = |from: &str, to: &str| {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("journal_highest", "journal_highest_gone");
    generation_of_files(&manager, "note", note(), 250);
    rename("journal_highest_gone", "journal_highest");
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running).1, "the zone is listed");
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        manager.set_checkpoint_limits_for_tests(2, u64::MAX)
    });
    assert!(!due(&manager), "a listed zone with no anchor");
    assert_eq!(
        manager.journal_transactions().get(&example_test()),
        Some(&crate::JournalCount::Unknown),
        "a listed zone with no anchor has no base to count from"
    );
    drop(manager);

    // A remake under the revision that lists the zone.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        manager.set_checkpoint_limits_for_tests(2, u64::MAX)
    });
    for n in 1..4 {
        update_n(&manager, n, 400);
    }
    assert!(due(&manager), "a listed zone with the anchor of a remake");
    assert_eq!(
        manager.journal_transactions().get(&example_test()),
        Some(&crate::JournalCount::Count(3)),
        "a listed zone with the anchor of a remake counts from it"
    );
}

/// A generation that takes away the update policy of `example.test`.
fn without_policy(manager: &ConfigManager, now: i64) {
    generation(
        manager,
        "no-policy",
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        now,
    );
}

/// A tick that checkpointed `example-test`, and left its marks with the base at the head.
fn quiet_ran(
    manager: &ConfigManager,
    ran: Option<(
        zone::ZoneId,
        Result<super::super::Checkpointed, crate::CommandError>,
    )>,
) {
    assert!(
        matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == example_test()),
        "{ran:?}"
    );
    let (marks, _) = running_record(manager);
    let marks = marks
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.base, marks.head);
}

/// The moment from which `example-test` is due.
fn ready_of(manager: &ConfigManager) -> std::time::Instant {
    manager.checkpoints.lock().unwrap().due[&example_test()].since
}

/// A generation that takes away the policy while transactions wait makes the zone quiet. It
/// is checkpointed five minutes after its last change, which can be before the generation,
/// and not sooner. A change made long ago is due at once. The wall clock is fixed, and the
/// monotonic moments are read around the generation, so a slow machine does not move them.
#[test]
fn a_zone_without_a_policy_is_checkpointed_five_minutes_after_its_last_change() {
    let second = std::time::Duration::from_secs(1);
    let (_dir, manager, live) = serving();
    manager.set_wall_clock_for_tests(|| 260);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    assert!(!due(&manager), "a zone with a policy");
    let before = std::time::Instant::now();
    without_policy(&manager, 260);
    let after = std::time::Instant::now();
    assert!(running_record(&manager).1.is_empty(), "marked, not listed");
    let ready = ready_of(&manager);
    let four = std::time::Duration::from_secs(240);
    assert!(
        before + four <= ready && ready <= after + four,
        "five minutes after the change, one minute before the generation"
    );
    assert!(
        manager
            .run_one_due_checkpoint(499, ready - second, false)
            .is_none(),
        "not sooner"
    );
    quiet_ran(&manager, manager.run_one_due_checkpoint(500, ready, false));
    assert!(serves(&live, "h1") && !due(&manager));

    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    let before = std::time::Instant::now();
    without_policy(&manager, 1_200);
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    assert!(before <= ready && ready <= after, "due at once");
    quiet_ran(
        &manager,
        manager.run_one_due_checkpoint(1_210, after, false),
    );
}

/// A quiet checkpoint survives a restart. A start within five minutes of the last change
/// notes the zone with the time that remains, read from the time of the change, on a wall
/// clock that the test fixes.
#[test]
fn a_quiet_checkpoint_survives_a_restart() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 210);
    drop(manager);
    let before = std::time::Instant::now();
    let (manager, _live, _replayed) =
        restarted_with(&dir, |manager| manager.set_wall_clock_for_tests(|| 320));
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    let three = std::time::Duration::from_secs(180);
    assert!(
        before + three <= ready && ready <= after + three,
        "three minutes remain"
    );
    assert!(
        manager
            .run_one_due_checkpoint(499, ready - std::time::Duration::from_secs(1), false)
            .is_none()
    );
    quiet_ran(&manager, manager.run_one_due_checkpoint(500, ready, false));
}

/// A zone that keeps its policy takes no quiet checkpoint, after a generation, at the start or
/// at a tick. A zone noted quiet that a policy covers again loses its entry.
#[test]
fn a_zone_with_a_policy_takes_no_quiet_checkpoint() {
    let t0 = std::time::Instant::now();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    generation(&manager, "note", note(), 210);
    assert!(!due(&manager), "after a generation");
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    assert!(!due(&manager), "at the start");
    let place = manager.journal_head(&example_test()).unwrap();
    let place = state::JournalPlace {
        journal: place.journal,
        sequence: place.sequence,
    };
    manager.note_quiet(&example_test(), place, at(t0, 0));
    assert!(
        manager
            .run_one_due_checkpoint(2_000, at(t0, 2_000), false)
            .is_none()
    );
    assert!(!due(&manager), "the entry is gone");
}

/// A newer change moves the moment of a quiet zone later, and an older one does not move it
/// back. A zone due past a limit stays due as it is.
#[test]
fn a_newer_change_moves_the_quiet_moment_and_a_limit_stays() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 200);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    let first = ready_of(&manager);
    manager.note_quiet(&example_test(), place, at(t0, 200));
    assert_eq!(ready_of(&manager), first, "the same place stays as it is");
    // A change past the place, as a producer of quiet changes notes it.
    let moved = state::JournalPlace {
        sequence: place.sequence + 1,
        ..place
    };
    manager.note_quiet(&example_test(), moved, at(t0, 200));
    assert_eq!(ready_of(&manager), at(t0, 500), "the newer change");
    manager.note_quiet(
        &example_test(),
        state::JournalPlace {
            sequence: place.sequence + 2,
            ..place
        },
        at(t0, 100),
    );
    assert_eq!(ready_of(&manager), at(t0, 500), "an older change");
    let tick = |seconds| manager.run_one_due_checkpoint(seconds, at(t0, seconds), false);
    assert!(tick(450).is_none());
    quiet_ran(&manager, tick(510));

    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_limits_for_tests(1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    manager.note_quiet(&example_test(), place, at(t0, 1_000));
    assert!(
        manager
            .run_one_due_checkpoint(300, at(t0, 100), false)
            .is_some(),
        "due past a limit"
    );
}

/// A listed zone with no anchor takes no quiet checkpoint, after the generation that lists it
/// or at the start. A listed zone with the anchor of a remake takes one.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_is_quiet_only_with_an_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut made =
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    made.append(&Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 1,
        command: [5; 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(made);
    let rename = |from: &str, to: &str| {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("journal_highest", "journal_highest_gone");
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    without_policy(&manager, 250);
    rename("journal_highest_gone", "journal_highest");
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running).1, "the zone is listed");
    assert!(!due(&manager), "after the generation");
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    assert!(!due(&manager), "at the start");
    drop(manager);

    // A remake under the revision that lists the zone. No generation leaves such a zone
    // listed with no policy: the one that takes the policy away marks the zone. So the start
    // scan is asked directly, as it asks for a zone without a policy, to show that the anchor
    // lets a listed zone through to its quiet reading.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted(&dir);
    update_n(&manager, 1, 400);
    assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
    assert!(!due(&manager), "a zone with a policy");
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running, &[(example_test(), false)]);
    let why = manager.checkpoints.lock().unwrap().due[&example_test()].why;
    assert_eq!(
        why,
        super::super::checkpoint::Why::Quiet,
        "a listed zone with the anchor of a remake"
    );
}

/// A quiet zone gives way to waiting updates up to the bound, as a zone past a limit does.
/// Its failure is kept, and a note of the same place within the hour does not bring it back.
#[test]
fn a_quiet_zone_gives_way_and_fails_as_a_zone_past_a_limit() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    assert!(
        manager
            .run_one_due_checkpoint(1_300, at(t0, 100), true)
            .is_none(),
        "updates wait"
    );
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let bound = 100 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap();
    assert!(matches!(
        manager.run_one_due_checkpoint(1_200 + bound, at(t0, bound), true),
        Some((_, Err(_)))
    ));
    assert_eq!(failed_checkpoints(&manager), 1);
    let place = manager.checkpoints.lock().unwrap().failed[&example_test()].place;
    manager.note_quiet(&example_test(), place, at(t0, bound + 60));
    assert!(!due(&manager), "the same place within the hour");
    let later = bound + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    assert!(matches!(
        manager.run_one_due_checkpoint(1_200 + later, at(t0, later), false),
        Some((_, Err(_)))
    ));
    assert_eq!(
        failed_checkpoints(&manager),
        2,
        "tried again after the hour"
    );
}

/// Only a generation that takes the policy away notes a zone quiet. A ripe quiet entry keeps
/// its moment through a note at the same place and an unrelated generation, so the bound of
/// its wait does not move: a busy tick at that bound runs it.
#[test]
fn an_unrelated_generation_leaves_a_quiet_entry_as_it_is() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let first = ready_of(&manager);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    manager.note_quiet(&example_test(), place, std::time::Instant::now());
    generation(&manager, "note", note(), 1_300);
    assert_eq!(ready_of(&manager), first);
    let bound = first + std::time::Duration::from_secs(CHECKPOINT_WAIT_SECONDS);
    quiet_ran(&manager, manager.run_one_due_checkpoint(2_000, bound, true));

    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    generation(&manager, "note", note(), 1_300);
    assert!(!due(&manager), "a generation that took no policy away");
}

/// A checkpoint by hand drops the entry that it reached. After a later change and a
/// generation that takes the policy away, nothing runs before five minutes after that change,
/// even where a stale entry is due now: the tick reads the moment again and puts it back.
#[test]
fn a_quiet_zone_runs_five_minutes_after_a_change_past_a_checkpoint_by_hand() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 330);
    manager.set_checkpoint_limits_for_tests(1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    assert!(due(&manager));
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 250),
        Ok(super::super::Checkpointed::Made(_))
    ));
    assert!(!due(&manager), "the checkpoint by hand drops its entry");
    manager.set_checkpoint_limits_for_tests(u64::MAX, u64::MAX);
    update_n(&manager, 2, 300);
    let before = std::time::Instant::now();
    without_policy(&manager, 330);
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    let left = std::time::Duration::from_secs(270);
    assert!(before + left <= ready && ready <= after + left);
    // A stale entry, due now.
    manager.note_due_for_tests(&example_test());
    let second = std::time::Duration::from_secs(1);
    assert!(
        manager
            .run_one_due_checkpoint(599, ready - second, false)
            .is_none(),
        "one second before five minutes after the change"
    );
    assert_eq!(
        manager.checkpoints.lock().unwrap().due[&example_test()].why,
        super::super::checkpoint::Why::Quiet,
        "put back"
    );
    quiet_ran(&manager, manager.run_one_due_checkpoint(600, ready, false));
}

/// A scan that cannot read a journal that is there notes its zone due now. The tick that
/// still cannot read it fails into the rules of a retry, and the one after the hour, which
/// reads it, checkpoints the zone.
#[test]
fn a_journal_that_does_not_read_at_the_scan_is_read_again_at_the_tick() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let path = journal(&dir);
    let away = path.with_extension("away");
    std::fs::rename(&path, &away).unwrap();
    std::fs::create_dir(&path).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running, &[(example_test(), false)]);
    assert!(due(&manager), "due now");
    let t0 = std::time::Instant::now();
    assert!(matches!(
        manager.run_one_due_checkpoint(2_000, t0, false),
        Some((_, Err(_)))
    ));
    assert!(
        manager
            .checkpoints
            .lock()
            .unwrap()
            .failed
            .contains_key(&example_test())
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&away, &path).unwrap();
    let later = i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    quiet_ran(
        &manager,
        manager.run_one_due_checkpoint(2_000 + later, at(t0, later), false),
    );
}

/// Make the directory of the journal of `example-test` a file, so neither the journal nor its
/// metadata reads, and give a closure that puts the directory back.
fn journal_unreadable(dir: &tempfile::TempDir) -> impl FnOnce() {
    let directory = journal(dir).parent().unwrap().to_path_buf();
    let away = directory.with_extension("away");
    std::fs::rename(&directory, &away).unwrap();
    std::fs::write(&directory, b"not a directory").unwrap();
    move || {
        std::fs::remove_file(&directory).unwrap();
        std::fs::rename(&away, &directory).unwrap();
    }
}

/// A quiet entry that is ripe at the place it was noted runs, though the wall clock of the
/// tick stepped back before the change: the tick keeps the moment it stored.
#[test]
fn a_ripe_quiet_entry_runs_after_the_clock_steps_back() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let after = std::time::Instant::now();
    quiet_ran(&manager, manager.run_one_due_checkpoint(100, after, false));
}

/// A scan whose journal and its metadata do not read, here because the directory of the
/// journal is a file, notes the zone due now. Only a journal that is cleanly not there is
/// passed over.
#[test]
fn a_journal_whose_metadata_does_not_read_is_noted_due() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let restore = journal_unreadable(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running, &[(example_test(), false)]);
    restore();
    assert!(due(&manager));
}

/// A tick whose checkpoint fails books the place that the journal holds under the lock, not
/// the empty place of a note that could not read it. So a note at that place within the hour
/// leaves the zone failed and not due.
#[test]
fn a_failed_tick_books_the_place_that_the_journal_holds() {
    let (dir, manager, _live, fail) = failing();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let restore = journal_unreadable(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running, &[(example_test(), false)]);
    restore();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let t0 = std::time::Instant::now();
    assert!(matches!(
        manager.run_one_due_checkpoint(1_300, t0, false),
        Some((_, Err(_)))
    ));
    let head = manager.journal_head(&example_test()).unwrap();
    let place = state::JournalPlace {
        journal: head.journal,
        sequence: head.sequence,
    };
    assert_eq!(
        manager.checkpoints.lock().unwrap().failed[&example_test()].place,
        place
    );
    manager.note_due(&example_test(), place, at(t0, 60));
    assert!(!due(&manager), "the same place within the hour");
}

/// A stale entry that is due before a ripe one is dropped, and the same tick runs the ripe one.
#[test]
fn a_stale_entry_ahead_of_a_ripe_one_leaves_the_tick_to_it() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `other-test` holds one update under its policy, below every limit.
    let other = zone::ZoneId::new("other-test").unwrap();
    let mut change = command("o0", other_update(1));
    if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
        *zone = other.clone();
    }
    change.origin = ChangeOrigin::DynamicUpdate {
        zone: "other-test".into(),
    };
    manager.submit_update(change, 200).unwrap();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let ripe = ready_of(&manager);
    manager.checkpoints.lock().unwrap().due.insert(
        other.clone(),
        super::super::checkpoint::Due {
            place: state::JournalPlace {
                journal: [0; 16],
                sequence: 0,
            },
            since: ripe.checked_sub(std::time::Duration::from_secs(1)).unwrap(),
            why: super::super::checkpoint::Why::Limit,
        },
    );
    quiet_ran(
        &manager,
        manager.run_one_due_checkpoint(1_300, std::time::Instant::now(), false),
    );
    assert!(!manager.checkpoints.lock().unwrap().due.contains_key(&other));
}

/// A zone that this process stopped takes no quiet entry after a generation that takes its
/// policy away.
#[test]
fn a_stopped_zone_takes_no_quiet_entry() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager
        .stopped
        .lock()
        .unwrap()
        .insert(example_test(), Arc::from("a test"));
    without_policy(&manager, 1_200);
    assert!(!due(&manager));
}

/// A zone that this build serves is not an operator's zone, so it is never one whose policy a
/// generation took away, even where an operator's zone of its id had a policy before.
#[test]
fn a_zone_of_this_build_is_never_one_whose_policy_went() {
    let (_dir, _manager, live) = serving();
    let policy = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .and_then(|zone| zone.policy().cloned());
    assert!(policy.is_some());
    let after = zone::Zones::new(Vec::new(), zone::Served::Locally).unwrap();
    let built_in = after
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 127.0.0.1\n";
    // The id of the zone of this build, at an apex that an operator can hold.
    let apex = dns_proto::Name::from_text("example.test").unwrap();
    let operators = zone::Zone::read(built_in.id().clone(), apex, text)
        .unwrap()
        .with_policy(policy);
    let before = zone::Zones::new(vec![operators], zone::Served::Upstream).unwrap();
    assert!(super::super::checkpoint::policy_removed(&before, &after).is_empty());
}

/// A journal made again past a real checkpoint reads as lost past the floor of the remake. The
/// updates after the checkpoint of a deleted journal are gone, the remade journal takes the
/// next update, and once that journal is deleted too, the start stops the zone again.
#[test]
fn a_remade_journal_past_a_real_checkpoint_is_lost_past_its_floor() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 210),
        Ok(super::super::Checkpointed::Made(_))
    ));
    update_n(&manager, 1, 220);
    update_n(&manager, 2, 230);
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "lost past the checkpoint");
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a lost journal takes a remake");
    };
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "h0") && !serves(&live, "h1"));
    update_n(&manager, 3, 600);
    assert!(serves(&live, "h3"));
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "the remade journal is lost past its floor"
    );
}

/// A journal cut to its header, whose id the ledger or this process knows past that header, is
/// not marked as an empty journal under records that changed: its transactions can come back
/// and move the marks forward onto records that do not hold them. The witness is the ledger's
/// highest sequence, or the head of this process where the outcome was not written.
#[cfg(debug_assertions)]
#[test]
fn an_empty_journal_behind_what_is_known_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    for witness in ["the ledger", "the head of this process"] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let (header, length) = Header::read(&bytes).unwrap();
        if witness == "the head of this process" {
            manager
                .control
                .lock_for_tests()
                .execute("DELETE FROM journal_highest", [])
                .unwrap();
        } else {
            manager
                .heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        std::fs::write(&path, &bytes[..length]).unwrap();
        assert!(manager.knows_past(header.id.octets(), 0), "{witness}");
        assert!(!manager.knows_past(header.id.octets(), 1), "{witness}");
        assert!(
            !manager.knows_past([9; 16], 0),
            "{witness}: another journal"
        );
        generation(
            &manager,
            "edit",
            super::super::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(
            record.journals.is_empty(),
            "{witness}: {:?}",
            record.journals
        );
        assert_eq!(record.unmarked, ["example-test"], "{witness}");
    }
}

/// An append whose publish panicked leaves the head unsettled, and the outcome unwritten. The
/// place of the unsettled head still witnesses the transaction: the journal cut to its header
/// is not marked as empty under records that changed.
#[test]
fn an_unsettled_head_witnesses_an_empty_journal() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command("u1", add("a", 1)), 200)
    }));
    assert!(first.is_err());
    let path = journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let (header, length) = Header::read(&bytes).unwrap();
    assert_eq!(
        manager
            .control
            .highest_sequence(header.id.octets())
            .unwrap(),
        None
    );
    std::fs::write(&path, &bytes[..length]).unwrap();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        super::super::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A first append that fails with an I/O error and writes nothing is no witness: the next
/// generation marks the empty journal at its base, under records that changed too.
#[test]
fn an_append_that_failed_is_no_witness() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert!(!manager.knows_past(header.id.octets(), 0));
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        super::super::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    let marks = &record.journals[..];
    assert_eq!(marks.len(), 1);
    assert_eq!((marks[0].base.sequence, marks[0].head.sequence), (0, 0));
}

/// A failed append keeps the place the journal held before it as the head, so a transaction
/// whose outcome was not written keeps its witness: the journal cut to its header is not marked
/// as empty under records that changed.
#[cfg(debug_assertions)]
#[test]
fn a_failed_append_keeps_the_witness_before_it() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM journal_highest", [])
        .unwrap();
    crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    let path = journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let (header, length) = Header::read(&bytes).unwrap();
    assert!(manager.knows_past(header.id.octets(), 0));
    assert!(!manager.knows_past(header.id.octets(), 1));
    std::fs::write(&path, &bytes[..length]).unwrap();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        super::super::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A ledger that cannot be read counts as knowing more, so an empty journal it cannot vouch for
/// takes the rules of a journal with history, and a journal of unknown origin is listed.
#[cfg(debug_assertions)]
#[test]
fn an_empty_journal_is_not_marked_where_the_ledger_cannot_be_read() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute(
            "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
            [],
        )
        .unwrap();
    assert!(manager.knows_past(header.id.octets(), 0));
    // The marks alone: the replay refuses a generation over a ledger that fails.
    generation_of_files(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A change that does not replay fails as `Failed`, with SERVFAIL, and every other reason of
/// `Zone::update` is refused with its own code. Each reads back from the ledger as the same
/// variant, so a retry gets the same answer.
#[test]
fn an_update_error_is_refused_or_failed_by_its_kind() {
    let name = dns_proto::Name::from_text("a.example.test").unwrap();
    let unreplayable = zone::UpdateError::Unreplayable {
        name: name.clone(),
        rtype: dns_proto::RecordType::A,
    };
    let failed = UpdateFailed::from_update(unreplayable);
    assert!(matches!(failed, UpdateFailed::Failed { .. }));
    assert!(matches!(
        UpdateFailed::from_problem(&failed.problem()),
        Some(UpdateFailed::Failed { .. })
    ));
    let refused = UpdateFailed::from_update(zone::UpdateError::NotZone { name });
    assert!(matches!(
        refused,
        UpdateFailed::Refused {
            rcode: Rcode::NOTZONE,
            ..
        }
    ));
    assert!(matches!(
        UpdateFailed::from_problem(&refused.problem()),
        Some(UpdateFailed::Refused {
            rcode: Rcode::NOTZONE,
            ..
        })
    ));
    // The refusal of a frozen zone is REFUSED, and reads back as itself, so a retry of the
    // same command carries the code 18 of a frozen zone too.
    let frozen = UpdateFailed::Frozen {
        reason: String::from("zone example-test is frozen"),
    };
    assert_eq!(frozen.rcode(), Rcode::REFUSED);
    assert!(matches!(
        UpdateFailed::from_problem(&frozen.problem()),
        Some(UpdateFailed::Frozen { .. })
    ));
}

/// The manager of a start over the state root of `dir`, in the order of the binary. First the
/// recovery, then `before`, as the reconcile of the start. That can publish a generation with
/// its journals replayed. Last `replay_and_publish`, the method the binary calls, with a
/// publish to `live`.
pub(in crate::command) fn restarted_with(
    dir: &tempfile::TempDir,
    before: impl FnOnce(&ConfigManager),
) -> (ConfigManager, Arc<Live>, Replayed) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(190).unwrap();
    before(&manager);
    let replayed = replay_start(&manager, &live);
    (manager, live, replayed)
}

/// `replay_and_publish` on the running revision, with a publish to `live`.
fn replay_start(manager: &ConfigManager, live: &Arc<Live>) -> Replayed {
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), super::super::CommandError>(())
        })
        .unwrap()
}

/// [`restarted`], with what the recovery of that one start did.
pub(in crate::command) fn restarted_recovered(
    dir: &tempfile::TempDir,
) -> (
    ConfigManager,
    Arc<Live>,
    Replayed,
    crate::command::Recovered,
) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let recovered = manager.recover(190).unwrap();
    let replayed = replay_start(&manager, &live);
    (manager, live, replayed, recovered)
}

pub(in crate::command) fn restarted(
    dir: &tempfile::TempDir,
) -> (ConfigManager, Arc<Live>, Replayed) {
    restarted_with(dir, |_| {})
}

/// Whether the zone that `live` serves holds a record at `label.example.test`.
fn serves(live: &Live, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

fn example_test() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// The start replays the journal onto the zone of the generation, so the updates answered
/// before it are served after it, and the next update finds the zone holding its journal.
#[test]
fn the_start_replays_the_journal_and_takes_further_updates() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert!(replayed.cut.is_empty() && replayed.stopped.is_empty());
    assert!(serves(&live, "a") && serves(&live, "b"));
    assert_eq!(
        manager
            .submit_update(command("u3", add("c", 3)), 300)
            .unwrap(),
        UpdateDone::Applied
    );
    assert!(serves(&live, "c"));
}

/// 2026-10-16 12:00:00 UTC, in seconds since 1970.
const NOON: i64 = 1_792_152_000;

/// A generation whose `server.toml` names `scheme` in `[zones]`.
fn scheme(manager: &ConfigManager, name: &str, scheme: &str, now: i64) {
    let text = format!("[zones]\nserial = \"{scheme}\"\n");
    generation(
        manager,
        name,
        super::super::tests::replace("server.toml", &text),
        now,
    );
}

/// The serial of the zone that `live` serves.
fn served_serial(live: &Live) -> u32 {
    (live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .soa()
        .serial)
        .value()
}

/// An update moves the serial by the scheme of `[zones]` in `server.toml`: under `date`, the
/// first change of a day writes `YYYYMMDD00`, the next one adds 1, and the next day starts at
/// `00` again.
#[test]
fn an_update_moves_the_serial_by_the_scheme_of_the_table() {
    let (dir, manager, live) = serving();
    scheme(&manager, "date", "date", 150);
    for (name, label, now) in [
        ("u1", "a", NOON),
        ("u2", "b", NOON + 60),
        ("u3", "c", NOON + 86_400),
    ] {
        manager
            .submit_update(command(name, add(label, 1)), now)
            .unwrap();
    }
    assert_eq!(
        transactions(&dir),
        [
            (1, 1, 2_026_101_600),
            (2, 2_026_101_600, 2_026_101_601),
            (3, 2_026_101_601, 2_026_101_700),
        ]
    );
    assert_eq!(served_serial(&live), 2_026_101_700);
}

/// The applier holds an update to `query_from` itself. An update applied after a generation
/// that narrowed the list is refused as a stranger's: REFUSED, and no journal, whatever the
/// query path saw before. The reason names no address, because it goes into the row of the
/// command. The list of the zone's `zone.toml` and the one of `[zones]` each narrow it, and a
/// list that holds the sender lets it apply.
#[test]
fn an_update_applied_after_the_list_narrowed_is_refused() {
    let zone_list = |list: &str| {
        super::super::tests::replace(
            "zones/example-test/zone.toml",
            &ZONE_META.replacen(EVERY_ADDRESS, &format!("query_from = [\"{list}\"]\n"), 1),
        )
    };
    let table_list = |list: &str| narrowed_table(&format!("[zones]\nquery_from = [\"{list}\"]\n"));
    for (name, narrowing) in [
        ("zone", zone_list("198.51.100.0/24")),
        ("table", table_list("198.51.100.0/24")),
    ] {
        let (dir, manager, _live) = serving();
        generation(&manager, name, narrowing, 150);
        let refused = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the sender left the list");
        assert!(
            matches!(&refused, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                if reason.contains("query_from") && !reason.contains(&sender().to_string())),
            "{name}: {refused}"
        );
        assert!(!journal(&dir).exists(), "{name}: a transaction was written");
    }
    for (name, widening) in [
        ("zone", zone_list("192.0.2.0/24")),
        ("table", table_list("192.0.2.0/24")),
    ] {
        let (dir, manager, _live) = serving();
        generation(&manager, name, widening, 150);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2)], "{name}");
    }
}

/// The `serial` of the zone's `zone.toml` wins over `[zones]`: under a table of `date`, a zone
/// of `increment` adds one, and a zone of `date` under a table of `increment` writes the day.
/// A second update keeps the scheme of the zone, which the zone after an update carries.
#[test]
fn the_serial_of_zone_toml_wins_over_the_table() {
    let with_serial = |word: &str| {
        ZONE_META.replacen(
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            &format!(
                "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"{word}\"\n"
            ),
            1,
        )
    };
    let (dir, manager, _live) = serving();
    scheme(&manager, "table", "date", 140);
    generation(
        &manager,
        "zone",
        super::super::tests::replace("zones/example-test/zone.toml", &with_serial("increment")),
        150,
    );
    for (name, label) in [("u1", "a"), ("u2", "b")] {
        manager
            .submit_update(command(name, add(label, 1)), NOON)
            .unwrap();
    }
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);

    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "zone",
        super::super::tests::replace("zones/example-test/zone.toml", &with_serial("date")),
        150,
    );
    for (name, label, now) in [("u1", "a", NOON), ("u2", "b", NOON + 60)] {
        manager
            .submit_update(command(name, add(label, 1)), now)
            .unwrap();
    }
    assert_eq!(
        transactions(&dir),
        [(1, 1, 2_026_101_600), (2, 2_026_101_600, 2_026_101_601)]
    );
}

/// A generation that changes the scheme counts from the next update on, with no restart. The
/// start replays the serials that the journal recorded, whatever the scheme is then, and the
/// update after it moves by the scheme of the active generation.
#[test]
fn a_new_scheme_counts_from_the_next_update() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    scheme(&manager, "unixtime", "unixtime", 250);
    manager
        .submit_update(command("u2", add("b", 2)), NOON)
        .unwrap();
    scheme(&manager, "date", "date", NOON + 10);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert_eq!(served_serial(&live), 1_792_152_000, "the serial recorded");
    manager
        .submit_update(command("u3", add("c", 3)), NOON + 20)
        .unwrap();
    assert_eq!(
        transactions(&dir),
        [
            (1, 1, 2),
            (2, 2, 1_792_152_000),
            (3, 1_792_152_000, 2_026_101_600),
        ]
    );
    assert_eq!(served_serial(&live), 2_026_101_600);
}

/// The serial reads its clock under the lock, after both questions of `wanted`, and the
/// ledger keeps the moment that the update arrived. An update dropped at the lock never reads
/// the clock. Review found the serial taken from the moment of arrival, which a queued update
/// can hold for seconds, across a midnight under `date`.
#[test]
fn the_serial_reads_its_clock_under_the_lock() {
    let (dir, manager, _live) = serving();
    scheme(&manager, "unixtime", "unixtime", 150);
    let asked = std::cell::RefCell::new(Vec::new());
    let wanted = || {
        asked.borrow_mut().push("wanted");
        true
    };
    let clock = || {
        asked.borrow_mut().push("clock");
        NOON
    };
    manager
        .submit_update_while(command("u1", add("a", 1)), 200, &wanted, &clock)
        .unwrap();
    assert_eq!(*asked.borrow(), ["wanted", "wanted", "clock"]);
    assert_eq!(transactions(&dir), [(1, 1, 1_792_152_000)]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!((row.received_at, row.finished_at), (200, Some(200)));

    let dropped = manager.submit_update_while(command("u2", add("b", 2)), 300, &|| false, &clock);
    assert!(
        matches!(dropped, Err(UpdateFailed::Abandoned)),
        "{dropped:?}"
    );
    assert_eq!(
        asked.borrow().len(),
        3,
        "the clock of a dropped update is not read"
    );
}

/// The reconcile of the start can publish a generation before the replay. The replayed snapshot
/// of the start then replaces it, so the answered update is served, and the next update
/// follows it.
#[test]
fn the_start_serves_the_replay_after_a_publish_of_the_reconcile() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (manager, live, replayed) =
        restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"), "the replayed zone, not the files");
    manager
        .submit_update(command("u2", add("b", 2)), 300)
        .unwrap();
    assert!(serves(&live, "a") && serves(&live, "b"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(
        serves(&live, "a") && serves(&live, "b"),
        "and again after the next start"
    );
}

/// A reconcile that publishes serves the update of the journal before the replay of the start,
/// with the head of the zone at its revision. Without a reconcile, nothing is published before
/// the replay. The start serves the update either way, and takes the next one.
#[test]
fn a_reconcile_that_publishes_serves_the_journal_before_the_replay() {
    for reconciles in [true, false] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, live, _replayed) = restarted_with(&dir, |manager| {
            let live = manager.live.as_ref().expect("a live pointer");
            if !reconciles {
                assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
                return;
            }
            generation(manager, "note", note(), 250);
            assert!(serves(live, "a"), "the reconcile serves the journal");
            let head = manager.head(&example_test());
            let revision = live.revision();
            assert!(
                matches!(head, Some(Head::At { revision: at, .. }) if at == revision),
                "{head:?}"
            );
        });
        assert!(serves(&live, "a"), "{reconciles}");
        let outcome = manager.submit_update(command("u2", add("b", 2)), 300);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{reconciles}");
    }
}

/// The replay starts past the base of the marks: a zone that holds the transaction at the base
/// replays the ones after it alone.
#[test]
fn the_replay_starts_past_the_base_of_the_marks() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let after_one = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    manager
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let id = reading.header.id.octets();
    let at = |n: usize| crate::generation::JournalMark {
        journal: id,
        sequence: reading.transactions[n].0.sequence,
        checksum: reading.transactions[n].1,
    };
    let marks = crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: at(0),
        head: at(1),
    };
    let zones_dir = dir.path().join("state").join(crate::zones::DIR);
    let running = manager.generations.current().unwrap().unwrap();
    let one = manager
        .replay_one(
            &zones_dir,
            &after_one,
            ZoneRecord {
                marks: Some(&marks),
                ..ZoneRecord::default()
            },
            running,
            ReadFor::Start,
        )
        .unwrap();
    assert_eq!(one.count, 1);
    let (zone, _) = one.replayed.unwrap();
    let b = dns_proto::Name::from_text("b.example.test").unwrap();
    assert!(zone.holds().any(|record| record.name == b));
}

/// A zone whose marked journal was made again as a remake: the first update makes journal 1,
/// a generation marks it, and the ledger records a remake of it. `write` puts the file of the
/// remake in place. Gives the id of the remake and the ledger.
fn remade(
    in_place: bool,
    write: impl FnOnce(&std::path::Path, &Header, &[u8]),
) -> (tempfile::TempDir, [u8; 16], state::ControlStore) {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let revision = manager.generations.current().unwrap().unwrap();
    drop(manager);
    let old = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Remake {
            from: Some(zone::journal::JournalId::new(first)),
        }),
    };
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let remake = state::Replacement::Remake { from: Some(first) };
    ledger
        .record_replacement(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            remake,
            state::FreezeRead::Unread,
        )
        .unwrap();
    if in_place {
        ledger.record_in_place(header.id.octets()).unwrap();
    }
    write(
        &dir.path().join("state").join(crate::zones::DIR),
        &header,
        &old,
    );
    (dir, header.id.octets(), ledger)
}

/// A note at `name`, a change of the configuration that touches no zone.
fn note_at(name: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("notes/{name}.md")),
        content: "x\n".into(),
    }
}

/// The marks of the zone in the running generation.
fn running_marks(manager: &ConfigManager) -> crate::generation::ZoneMarks {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    assert_eq!(record.journals.len(), 1, "{:?}", record.journals);
    record.journals[0].clone()
}

/// A cut below the head mark moves the head to the cut journal. The head mark is
/// above the point of the cut, so its pair does not count and the cut need not hold it. The
/// base stays the floor, the parent's base in the journal cut, so base and head name two
/// journals. A restart, an update, the next generation and another restart read them so.
#[test]
fn a_cut_below_the_head_mark_moves_the_marks() {
    let (dir, manager, _live) = serving();
    for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201), ("u3", "c", 202)] {
        manager
            .submit_update(command(name, add(label, 1)), at)
            .unwrap();
    }
    generation(&manager, "n1", note_at("one"), 250);
    let parent = running_marks(&manager);
    assert_eq!(parent.head.sequence, 3);
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 1,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    let checksum = kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    let marks = running_marks(&manager);
    assert_eq!(marks.base, parent.base);
    assert_eq!(
        marks.head,
        crate::generation::JournalMark {
            journal: cut.id.octets(),
            sequence: 1,
            checksum,
        }
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(serves(&live, "a") && !serves(&live, "b"));
    manager
        .submit_update(command("u4", add("d", 4)), 400)
        .unwrap();
    generation(&manager, "n3", note_at("three"), 450);
    let marks = running_marks(&manager);
    assert_eq!(marks.base, parent.base);
    assert_eq!(
        (marks.head.journal, marks.head.sequence),
        (cut.id.octets(), 2)
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "d"));
}

/// A ledger that cannot give the chain or the pairs keeps the parent's marks, even where the
/// header of the file names a remake.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_keeps_the_marks() {
    for table in ["journals", "journal_highest"] {
        let (dir, _remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        drop(ledger);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        let parent = running_marks(&manager);
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
            .unwrap();
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager), parent, "{table}");
    }
}

/// A cut that holds fewer frames than its point is lost, so the generation keeps the parent's
/// marks. The cut at 2 holds frame 1 alone, and the point of the cut, the ledger and
/// the head of this process know sequence 2. Each mark of the parent is held, so only the lost
/// rule keeps the marks off the cut.
#[test]
fn a_cut_short_of_its_point_keeps_the_marks() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "n1", note_at("one"), 250);
    let parent = running_marks(&manager);
    // A start replays the journal onto the files, and the zone takes updates again.
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .submit_update(command("u2", add("b", 2)), 260)
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 2,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
    // The start reads the cut as lost too.
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
}

/// A remake that ends short of a sequence that the ledger knows of it is lost, so the
/// generation keeps the parent's marks. Only the ledger's pair is past the end here.
#[cfg(debug_assertions)]
#[test]
fn a_remake_short_of_the_ledger_keeps_the_marks() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    drop(ledger);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let parent = running_marks(&manager);
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.as_slice()],
        )
        .unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
}

/// A remake of a marked zone moves the marks to the remake through two generations and a
/// restart. The first generation after the remake moves the base to the floor, the
/// header base of the remake, and the second keeps it there. The restart stops nothing.
#[test]
fn a_remake_of_a_marked_zone_moves_the_marks() {
    let (dir, remake, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let floor = crate::generation::JournalMark {
        journal: remake,
        sequence: 0,
        checksum: [0; 32],
    };
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager).base, floor);
    assert_eq!(running_marks(&manager).head, floor);
    generation(&manager, "n3", note_at("three"), 310);
    assert_eq!(running_marks(&manager).base, floor);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(running_marks(&manager).base, floor);
}

/// A remake whose file does not hold its floor keeps the parent's marks: the ledger records the
/// remake at base 5, and its header says 0. The rule of the two bases stops the zone before the
/// check of the floor does.
#[cfg(debug_assertions)]
#[test]
fn a_remake_that_does_not_hold_its_floor_keeps_the_marks() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let hex: String = remake.iter().map(|octet| format!("{octet:02x}")).collect();
    ledger
        .lock_for_tests()
        .execute_batch(&format!(
            "UPDATE journals SET base = 5 WHERE journal = x'{hex}'"
        ))
        .unwrap();
    drop(ledger);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let reason = &replayed.stopped[0].1;
    assert!(
        reason.contains("is below the base 5 that the ledger records"),
        "{reason}"
    );
    let parent = running_marks(&manager);
    assert_ne!(parent.base.journal, remake);
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
}

/// The marks of the zone in the running generation, and whether it lists the zone.
fn running_record(manager: &ConfigManager) -> (Vec<crate::generation::ZoneMarks>, Vec<String>) {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    (record.journals, record.unmarked)
}

/// A cut of a journal that no generation marks takes the first marking from its floor:
/// the base is the anchor, the header base of the journal made under the parent,
/// and the head is the last frame of the cut.
#[test]
fn a_cut_of_an_unmarked_journal_is_marked_from_its_floor() {
    let (dir, manager, _live) = serving();
    for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201)] {
        manager
            .submit_update(command(name, add(label, 1)), at)
            .unwrap();
    }
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 1,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    let checksum = kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n1", note_at("one"), 300);
    let marks = running_marks(&manager);
    assert_eq!(
        marks.base,
        crate::generation::JournalMark {
            journal: first.octets(),
            sequence: 0,
            checksum: [0; 32],
        }
    );
    assert_eq!(
        marks.head,
        crate::generation::JournalMark {
            journal: cut.id.octets(),
            sequence: 1,
            checksum,
        }
    );
}

/// A generation made while the journal of a zone that no generation marks is lost keeps the
/// anchor as base and head. The file holds another journal of the zone. An edit of
/// the records of the lost zone lists it instead.
#[test]
fn a_generation_while_a_journal_is_lost_keeps_the_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for edit in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let anchor = crate::generation::JournalMark {
            journal: reading.header.id.octets(),
            sequence: 0,
            checksum: [0; 32],
        };
        std::fs::remove_file(journal(&dir)).unwrap();
        let other = Header {
            id: new_id(),
            ..reading.header.clone()
        };
        drop(Journal::create(&zones, &other).unwrap());
        if edit {
            with_records(&manager, "host IN A 192.0.2.80\n");
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{journals:?}");
            assert_eq!(unmarked, ["example-test"]);
        } else {
            generation(&manager, "n1", note_at("one"), 300);
            let marks = running_marks(&manager);
            assert_eq!((marks.base, marks.head), (anchor, anchor));
        }
    }
}

/// The journal of a zone with an anchor under the parent, which the parent does not mark.
/// A journal damaged after a whole frame does not read, and neither does a header
/// cut short that the ledger records in place, nor a journal that is or is behind a link to
/// nothing. So each keeps the anchor as base and head. A missing journal that a waiting command
/// names is lost, and keeps the anchor too. A missing journal that took no transaction is not
/// lost. Neither is a header cut short that is not in place, so the generation records nothing.
/// The check of a generation refuses one over a journal that is a link to nothing. So the marks
/// of that case come from a generation checked against its files alone.
#[test]
fn a_journal_of_an_anchored_zone_that_does_not_read_keeps_the_anchor() {
    let cases = [
        ("damaged", true),
        ("header cut short", true),
        ("header cut short, not in place", false),
        ("missing", false),
        ("missing, a command waits", true),
        #[cfg(unix)]
        ("behind a link to nothing", true),
        #[cfg(unix)]
        ("a link to nothing", true),
    ];
    for (case, kept) in cases {
        let (dir, manager, live) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let mut made = Journal::create(&zones, &header).unwrap();
        if case == "damaged" {
            // Two frames, so the damage of the second leaves a whole frame before it.
            for sequence in [1, 2] {
                made.append(&Transaction {
                    kind: Kind::Change,
                    sequence,
                    serial_before: Serial::new(1),
                    serial_after: Serial::new(2),
                    time: 1,
                    command: command_digest(&id("u0")),
                    removed: Vec::new(),
                    added: Vec::new(),
                    noted: Vec::new(),
                })
                .unwrap();
            }
        }
        drop(made);
        if case != "header cut short, not in place" {
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        let anchor = crate::generation::JournalMark {
            journal: header.id.octets(),
            sequence: 0,
            checksum: [0; 32],
        };
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        match case {
            "damaged" => {
                let last = bytes.len() - 40;
                bytes[last] ^= 0xff;
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            "header cut short" | "header cut short, not in place" => {
                std::fs::write(journal(&dir), &bytes[..10]).unwrap();
            }
            "behind a link to nothing" => {
                let directory = zones.join("example-test");
                std::fs::remove_dir_all(&directory).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            "a link to nothing" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), journal(&dir)).unwrap();
            }
            _ => std::fs::remove_file(journal(&dir)).unwrap(),
        }
        if case == "missing, a command waits" {
            manager
                .control
                .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 290)
                .unwrap();
        }
        // A link to nothing cannot be opened, so the check of the generation refuses it. The
        // zone keeps serving. Its marks come from a generation checked against its files alone.
        if case == "a link to nothing" {
            let error = manager
                .submit(super::super::tests::command("n1", note_at("one")), 300)
                .expect_err("the journal cannot be opened");
            assert!(
                error.to_string().contains("can be submitted again"),
                "{case}: {error}"
            );
            assert_eq!(stop_of(&live), Some(None), "{case}");
            generation_of_files(&manager, "n1-of-the-files", note_at("one"), 310);
        } else {
            generation(&manager, "n1", note_at("one"), 300);
        }
        let (journals, unmarked) = running_record(&manager);
        assert!(unmarked.is_empty(), "{case}: {unmarked:?}");
        if !kept {
            assert!(journals.is_empty(), "{case}: {journals:?}");
        } else {
            assert_eq!(journals.len(), 1, "{case}: {journals:?}");
            assert_eq!(
                (journals[0].base, journals[0].head),
                (anchor, anchor),
                "{case}"
            );
        }
    }
}

/// A lost journal keeps the anchor, not the floor. The journal of the anchor was
/// remade under the parent, so the floor is the header base of the remake, and the ledger knows
/// sequence 3 of the remake past its end.
#[cfg(debug_assertions)]
#[test]
fn a_lost_remake_keeps_the_anchor_not_the_floor() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let remake = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
    };
    manager
        .control
        .record_replacement(
            remake.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Remake {
                from: Some(first.octets()),
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    drop(Journal::create(&zones, &remake).unwrap());
    manager.control.record_in_place(remake.id.octets()).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.id.octets().as_slice()],
        )
        .unwrap();
    generation(&manager, "n1", note_at("one"), 300);
    let marks = running_marks(&manager);
    let anchor = crate::generation::JournalMark {
        journal: first.octets(),
        sequence: 0,
        checksum: [0; 32],
    };
    assert_eq!((marks.base, marks.head), (anchor, anchor));
}

/// A ledger that cannot give the chain lists a zone whose journal is missing and whose
/// directory is there, because the journal can be one that the ledger knows in place. A zone
/// with no directory never had a journal, and the generation records nothing for it.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_lists_a_zone_with_a_missing_journal() {
    for directory in [true, false] {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        if directory {
            std::fs::create_dir_all(zones.join("example-test")).unwrap();
        }
        manager
            .control
            .lock_for_tests()
            .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
            .unwrap();
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "n1", note_at("one"), 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(journals.is_empty(), "{journals:?}");
        if directory {
            assert_eq!(unmarked, ["example-test"]);
        } else {
            assert!(unmarked.is_empty(), "{unmarked:?}");
        }
    }
}

/// A remake of a zone that the parent lists, made under that parent, takes the first marking
/// from its floor, the header base of the remake. An edit of the records lists the
/// zone again, because the remake holds a transaction past its floor. A remake that is missing
/// and not lost bound the zone again, and its files hold every known transaction, so the
/// generation records nothing for the zone.
#[test]
fn a_remake_of_a_listed_zone_is_marked_from_its_floor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for case in ["marked", "edited", "missing"] {
        let edit = case == "edited";
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"]);
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let remake = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
        };
        manager
            .control
            .record_replacement(
                remake.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Remake {
                    from: Some(first.octets()),
                },
                state::FreezeRead::Unread,
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut made = Journal::create(&zones, &remake).unwrap();
        let checksum = made.append(&reading.transactions[0].0).unwrap();
        drop(made);
        manager.control.record_in_place(remake.id.octets()).unwrap();
        if case == "missing" {
            // The remake took no update, so nothing that the ledger knows is past its floor.
            std::fs::remove_file(journal(&dir)).unwrap();
            generation(&manager, "n1", note_at("one"), 300);
            let (journals, unmarked) = running_record(&manager);
            assert!(
                journals.is_empty() && unmarked.is_empty(),
                "{journals:?} {unmarked:?}"
            );
            continue;
        }
        if edit {
            generation(
                &manager,
                "records-2",
                super::super::tests::replace(
                    "zones/example-test/records.zone",
                    &format!("{ZONE_RECORDS}host IN A 192.0.2.81\n"),
                ),
                300,
            );
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{journals:?}");
            assert_eq!(unmarked, ["example-test"]);
        } else {
            generation(&manager, "n1", note_at("one"), 300);
            let marks = running_marks(&manager);
            let journal = remake.id.octets();
            assert_eq!(
                (marks.base, marks.head),
                (
                    crate::generation::JournalMark {
                        journal,
                        sequence: 0,
                        checksum: [0; 32],
                    },
                    crate::generation::JournalMark {
                        journal,
                        sequence: 1,
                        checksum,
                    },
                )
            );
        }
    }
}

/// A remake of a marked journal: the marks name the journal before it, so their pairs do not
/// count, and they are no reason for a stop.
#[test]
fn a_remade_journal_is_not_stopped_by_the_marks_before_it() {
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
}

/// A remade journal that ends short of a sequence that the ledger knows of it is lost.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_short_of_the_ledger_is_lost() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    ledger
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.as_slice()],
        )
        .unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A header cut short of a remake that the ledger does not record in place is a create that
/// did not finish: the start moves it aside, whatever the marks, and the marked zone then
/// serves its files until the next update makes its journal again. In place, it does not read,
/// and the zone is stopped.
#[test]
fn a_header_cut_short_moves_aside_unless_its_journal_is_in_place() {
    let short = |zones: &std::path::Path, header: &Header, _: &[u8]| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let directory = zones.join(header.zone.as_str());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(FILE), &bytes[..20]).unwrap();
    };
    // The zone is marked, so once the header is moved aside its journal is missing. It is not
    // lost, so the zone serves its files until the next update makes the journal again, as
    // the next start reads it too.
    let (dir, _, _ledger) = remade(false, short);
    let (_manager, _live, replayed) = restarted(&dir);
    let torn = journal(&dir).with_file_name(format!("{FILE}.torn"));
    assert!(torn.exists() && !journal(&dir).exists());
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("makes it again"));
    let (_manager, _live, again) = restarted(&dir);
    assert!(again.stopped.is_empty(), "{:?}", again.stopped);
    assert_eq!(again.at_files, replayed.at_files, "the next start agrees");

    let (dir, _, _ledger) = remade(true, short);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the file stays");
}

/// A command left at `received` with no revision names its zones, or every zone where it
/// names none.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_command_names_its_zones() {
    let (_dir, manager, _live) = serving();
    let other = zone::ZoneId::new("other-test").unwrap();
    assert!(!manager.waiting_names(&example_test()));
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    assert!(manager.waiting_names(&example_test()));
    assert!(!manager.waiting_names(&other));
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM command_zones", [])
        .unwrap();
    assert!(
        manager.waiting_names(&other),
        "a command that names no zone"
    );
}

/// A mark whose pair counts and that the journal does not hold, with the same sequence and
/// another checksum, stops the zone.
#[test]
fn a_counting_mark_that_the_journal_does_not_hold_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    let (header, mut reading) = {
        let bytes = std::fs::read(&path).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        (reading.header.clone(), reading)
    };
    let (mut changed, _) = reading.transactions.remove(0);
    changed.time += 1;
    std::fs::remove_file(&path).unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let mut rewritten = Journal::create(&zones, &header).unwrap();
    rewritten.append(&changed).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("marks"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// A remade journal that carries a frame replays it from its floor, the base of the remake.
#[test]
fn a_remade_journal_replays_its_frames_from_its_floor() {
    // The remake carries the one transaction of the journal before it, which adds `a` onto
    // the files that the generation holds.
    let (dir, _, _ledger) = remade(true, |zones, header, old| {
        let (transaction, _) = zone::journal::read(old).unwrap().transactions.remove(0);
        let mut journal = Journal::create(zones, header).unwrap();
        journal.append(&transaction).unwrap();
    });
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a"), "the frame of the remake was replayed");
}

/// With a ledger that cannot be read, a missing journal stops only a zone that had one: a
/// zone that the revision marks keeps its stop, and a zone that never had a journal serves
/// its files. A header cut short stays where it is, and stops its zone.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_be_read_stops_only_a_zone_that_had_a_journal() {
    let break_ledger = |dir: &tempfile::TempDir| {
        state::ControlStore::open(&dir.path().join("state"))
            .unwrap()
            .lock_for_tests()
            .execute("ALTER TABLE journals RENAME TO journals_gone", [])
            .unwrap();
    };
    let (dir, manager, _live) = serving();
    drop(manager);
    break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    std::fs::write(journal(&dir), &whole[..20]).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the header stays where it is");
}

/// With no ledger, an unmarked zone whose journal took an answered update and lost its file
/// stops, because the directory of the zone says it had a journal. A zone that a head names
/// stops too. A header cut short of such a zone stays where it is.
#[cfg(debug_assertions)]
#[test]
fn with_no_ledger_a_zone_with_a_journal_directory_stops() {
    let break_ledger = |dir: &tempfile::TempDir| {
        state::ControlStore::open(&dir.path().join("state"))
            .unwrap()
            .lock_for_tests()
            .execute("ALTER TABLE journals RENAME TO journals_gone", [])
            .unwrap();
    };
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    std::fs::write(journal(&dir), &whole[..20]).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the header stays where it is");

    // The directory gone too, but a head of this process names the zone.
    std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap();
    let head = Head::At {
        place: JournalPlace {
            journal: [1; 16],
            sequence: 1,
        },
        history: [0; 32],
        revision: 1,
        header_base: 0,
    };
    let (_manager, _live, replayed) =
        restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    // Without the head, the zone serves its files and takes no update.
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
}

/// A file whose header base is not the floor that the ledger records does not hold the point
/// that its files start from, and the zone stops.
#[test]
fn a_journal_that_does_not_hold_its_floor_stops_the_zone() {
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        let moved = Header {
            base: 3,
            base_checksum: [3; 32],
            ..header.clone()
        };
        drop(Journal::create(zones, &moved).unwrap());
    });
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("does not hold the point"),
        "{}",
        replayed.stopped[0].1
    );
}

/// After a start, a remade journal takes updates: the marks of the journal before it do not
/// count, and the zone served holds the remake, which holds nothing past its floor. Once the
/// ledger knows a sequence past its end, the next update is refused as lost.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_takes_updates_until_it_is_lost() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        manager
            .submit_update(command("u2", add("b", 2)), 300)
            .unwrap(),
        UpdateDone::Applied
    );
    assert_eq!(
        manager.control.places_of(&id("u2")).unwrap()[0].journal,
        remake
    );

    ledger
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [remake.as_slice()],
        )
        .unwrap();
    let error = manager
        .submit_update(command("u3", add("c", 3)), 310)
        .expect_err("the journal is lost");
    assert!(error.to_string().contains("is lost"), "{error}");
}

/// A missing journal of a zone with an anchor, that the ledger records in place and that is
/// not lost, leaves the zone at its files: the health report names it. A command that waits at
/// `received` and names the zone makes the journal lost for the remake, so the
/// update makes no remake, and `bound`, which reads no waiting command, refuses it as missing.
#[test]
fn a_missing_journal_in_place_leaves_its_zone_at_its_files() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].1, ZoneState::AtFiles);
    // A command that waits at `received` and names the zone does not make the journal lost
    // for `bound`, because the update that `bound` binds waits there itself.
    manager
        .control
        .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
        .unwrap();
    let error = manager
        .submit_update(command("u1", add("a", 1)), 300)
        .expect_err("the zone takes no update");
    assert!(error.to_string().contains("missing"), "{error}");
    assert!(!error.to_string().contains("lost"), "{error}");
}

/// The check before a remake writes nothing, and a remake comes only where each part holds.
/// The setup is a journal in place under the running revision, missing after a
/// restart, and not lost. With no check that fails, the update makes the remake and applies. A
/// head that did not settle, a stopped zone, a `pending.jnl`, and a link to nothing or a file
/// in place of the directory of the zone or of `zones/` make no remake. A remake whose ledger
/// write fails answers SERVFAIL and writes no row of the update, and the next update finishes
/// what it left and applies. A retry of an update that the ledger holds as activated makes no
/// remake, and is answered from the ledger. An update that the policy refuses makes no remake,
/// and neither does one whose sender a generation took out of `query_from`.
#[cfg(debug_assertions)]
#[test]
fn a_remake_comes_only_after_its_check() {
    for case in [
        "remade",
        "unsettled",
        "stopped",
        "fails",
        "retry",
        "pending",
        #[cfg(unix)]
        "a link to nothing",
        #[cfg(unix)]
        "zones a link to nothing",
        "not a directory",
        "refused",
        "outside query_from",
    ] {
        let (dir, manager, _live) = serving();
        // Before the journal is recorded, so its anchor is under the revision that narrows.
        if case == "outside query_from" {
            generation(
                &manager,
                "narrow",
                narrowed_table("[zones]\nquery_from = [\"198.51.100.0/24\"]\n"),
                120,
            );
        }
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, _replayed) = restarted(&dir);
        let rows = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                .unwrap()
        };
        let payload = Payload::ZoneUpdate {
            zone: example_test(),
            update: add("a", 1),
            sender: sender(),
            transport: Transport::Tcp,
        };
        match case {
            "unsettled" => manager.set_head(
                &example_test(),
                Head::Unsettled {
                    known: JournalPlace {
                        journal: header.id.octets(),
                        sequence: 0,
                    },
                },
            ),
            "stopped" => {
                let mut snapshot = (*live.snapshot()).clone();
                let stops = [(example_test(), Arc::from("a test stops it"))];
                snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
                live.publish(snapshot);
            }
            "fails" => manager
                .control
                .lock_for_tests()
                .execute_batch(
                    "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                     BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                )
                .unwrap(),
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            "a link to nothing" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            "zones a link to nothing" => {
                let zones = dir.path().join("state").join(crate::zones::DIR);
                std::fs::remove_dir_all(&zones).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones).unwrap();
            }
            "not a directory" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::fs::write(&directory, b"a file").unwrap();
            }
            "retry" => {
                let summary = super::super::summarize(&payload);
                manager
                    .control
                    .record_without_revision(&id("u1"), &origin(), &summary, &["example-test"], 250)
                    .unwrap();
                manager
                    .control
                    .set_state(&id("u1"), CommandState::Activated, None, 260)
                    .unwrap();
            }
            _ => {}
        }
        let sent = match case {
            "refused" => sent_by(command("u1", add("a", 1)), stranger(), Transport::Tcp),
            _ => command("u1", add("a", 1)),
        };
        let result = manager.submit_update(sent, 300);
        let made = journal(&dir).exists();
        match case {
            "remade" => {
                result.unwrap();
                assert!(made, "{case}");
                assert_eq!(rows(&manager), 2, "{case}");
            }
            "fails" => {
                let error = result.expect_err("the remake fails");
                assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
                assert!(manager.control.get(&id("u1")).unwrap().is_none(), "{case}");
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
                // Step 1 left a `.new` that the ledger does not record. The next update moves
                // it aside, makes the remake, and applies.
                let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                assert!(new.exists(), "{case}");
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch("DROP TRIGGER no_remake")
                    .unwrap();
                manager
                    .submit_update(command("u2", add("b", 2)), 310)
                    .unwrap();
                assert!(journal(&dir).exists() && !new.exists(), "{case}");
                assert_eq!(rows(&manager), 2, "{case}");
            }
            "retry" => {
                assert!(matches!(result, Ok(UpdateDone::Repeated)), "{result:?}");
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
            }
            _ => {
                let error = result.expect_err("no remake, so the update is refused");
                assert!(
                    !error.to_string().contains("cannot be made again"),
                    "{case}: no remake was tried: {error}"
                );
                assert!(
                    !error.to_string().contains("a new journal of zone"),
                    "{case}: no new journal was read: {error}"
                );
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
                let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                assert!(!new.exists(), "{case}");
            }
        }
    }
}

/// A check of a remake that reads the journal as lost for a kept command, a remake that fails,
/// and a finish of a `.new` that fails each name the zone at its files with the reason, in
/// place of the reason of the start. The kept command stands for an update of this
/// run whose outcome was not recorded: the start would stop the zone for one of an earlier run.
/// The next update that passes the check ends the entry, or one that `bound` accepts once the
/// file is back. In the case of the failure, the row of that update fails too, so `bound` never
/// accepts the zone, and only the pass of the check ends the entry.
#[cfg(debug_assertions)]
#[test]
fn a_refused_or_failed_remake_is_named_until_an_update_passes_the_check() {
    for case in ["kept command", "file back", "fails", "unfinished"] {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, _replayed) = restarted(&dir);
        let states = |manager: &ConfigManager| -> Vec<(ZoneState, String)> {
            manager
                .zone_states(&live.snapshot())
                .into_iter()
                .map(|(_, state, reason)| (state, reason.to_string()))
                .collect()
        };
        let start = states(&manager);
        assert_eq!(start.len(), 1, "{case}: {start:?}");
        assert!(start[0].1.contains("makes it again"), "{case}: {start:?}");
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        match case {
            "kept command" | "file back" => {
                manager
                    .control
                    .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
                    .unwrap();
            }
            "fails" => manager
                .control
                .lock_for_tests()
                .execute_batch(
                    "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                     BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                )
                .unwrap(),
            _ => std::fs::create_dir(&new).unwrap(),
        }
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .expect_err("no remake is made");
        let named = states(&manager);
        assert_eq!(named.len(), 1, "{case}: {named:?}");
        assert_eq!(named[0].0, ZoneState::AtFiles, "{case}");
        let reason = &named[0].1;
        match case {
            "kept command" | "file back" => {
                assert!(reason.contains("is lost"), "{case}: {reason}");
                assert!(reason.contains("waiting command"), "{case}: {reason}");
            }
            "fails" => {
                assert!(reason.contains("did not finish"), "{case}: {reason}");
                assert!(reason.contains("no remake"), "{case}: {reason}");
            }
            _ => assert!(reason.contains("cannot be finished"), "{case}: {reason}"),
        }
        match case {
            "kept command" => {
                manager
                    .control
                    .set_state(&id("u0"), CommandState::Failed, Some("settled"), 305)
                    .unwrap();
                manager
                    .submit_update(command("u2", add("b", 2)), 310)
                    .unwrap();
            }
            "file back" => {
                // The check returns while the file is there, and `bound` accepts the zone.
                drop(Journal::create(&zones, &header).unwrap());
                manager
                    .submit_update(command("u2", add("b", 2)), 310)
                    .unwrap();
            }
            "fails" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch(
                        "DROP TRIGGER no_remake;
                         CREATE TRIGGER no_row BEFORE INSERT ON commands
                         BEGIN SELECT RAISE(ABORT, 'no row'); END;",
                    )
                    .unwrap();
                let error = manager
                    .submit_update(command("u2", add("b", 2)), 310)
                    .expect_err("the row of the update fails");
                assert!(error.to_string().contains("no row"), "{error}");
                assert!(journal(&dir).exists(), "{case}: the remake is made");
            }
            _ => {
                std::fs::remove_dir(&new).unwrap();
                manager
                    .submit_update(command("u2", add("b", 2)), 310)
                    .unwrap();
            }
        }
        assert!(
            states(&manager).is_empty(),
            "{case}: {:?}",
            states(&manager)
        );
    }
}

/// The manager of a journal command: the root opened with no server and no start.
fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap()
}

/// A marked zone: an update makes journal 1, and a generation marks it. Gives its id.
fn marked() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    (dir, first)
}

/// A zone with an anchor takes a remake only where the start stops it for its journal:
/// a lost journal, a missing one whose transaction the ledger knows, or a file of
/// another zone. The remake replaces the current journal, counts the known transactions past
/// its floor, and names the waiting commands. A journal that replays, or one missing that
/// holds no transaction, which the next update makes again, is refused. So are a zone that the
/// revision does not hold, a command with a revision that a start has not settled, and a
/// `pending.jnl`.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_an_anchor_is_remade_only_where_its_journal_stops_it() {
    let decide = |case: &str| {
        let (dir, first) = match case {
            // A journal in place under the running revision that holds no transaction.
            "missing and empty" => {
                let (dir, manager, _live) = serving();
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let revision = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                    .unwrap();
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &header).unwrap());
                manager.control.record_in_place(header.id.octets()).unwrap();
                (dir, header.id.octets())
            }
            _ => marked(),
        };
        let manager = stopped(&dir);
        let zone = match case {
            "not held" => zone::ZoneId::new("nope-test").unwrap(),
            _ => example_test(),
        };
        match case {
            "lost" | "waiting" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
            }
            "other zone" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    zone: zone::ZoneId::new("other-test").unwrap(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let zones = dir.path().join("state").join(crate::zones::DIR);
                let made = Journal::create(&zones, &other).unwrap();
                drop(made);
                let other_file = zones.join("other-test").join(FILE);
                std::fs::rename(other_file, journal(&dir)).unwrap();
            }
            "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
            // The row of journal 1 names no zone, and the file holds it under the header of
            // another zone.
            "no zone" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                let bytes = std::fs::read(journal(&dir)).unwrap();
                let (own, _) = Header::read(&bytes).unwrap();
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    zone: zone::ZoneId::new("other-test").unwrap(),
                    ..own
                };
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &other).unwrap());
                std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
            }
            "unsettled" => {
                manager
                    .control
                    .record(&id("c9"), &origin(), "a change", 260)
                    .unwrap();
            }
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            // A row from before migration 5, lost: with no file, with the file of this zone, or
            // with a file of another journal of another zone, the remake gives it its zone.
            "no zone, missing" | "no zone, own file" | "no zone, other journal" => {
                let ledger = manager.control.lock_for_tests();
                ledger
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                ledger
                    .execute(
                        "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                drop(ledger);
                if case != "no zone, own file" {
                    std::fs::remove_file(journal(&dir)).unwrap();
                }
                if case == "no zone, other journal" {
                    let other = Header {
                        zone: zone::ZoneId::new("other-test").unwrap(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &other).unwrap());
                    std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
                }
            }
            // A crafted cut of journal 1 with the id of zeros, no journal of the chain.
            "zero id" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let zeros = Header {
                    zone: example_test(),
                    id: zone::journal::JournalId::new([0; 16]),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: Some(zone::journal::Replacement::Cut {
                        at: 1,
                        from: zone::journal::JournalId::new(first),
                    }),
                };
                // Written by hand, because the writer refuses a header it cannot read back.
                let mut bytes = Vec::new();
                zeros.write(&mut bytes);
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            "not a directory" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::fs::write(&directory, b"a file").unwrap();
            }
            #[cfg(unix)]
            "a link to nothing" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            _ => {}
        }
        if case == "waiting" {
            manager
                .control
                .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
                .unwrap();
            // A command of another zone is not named. One that names no zone, from before
            // migration 5, waits for every zone and is named.
            manager
                .control
                .record_without_revision(&id("u8"), &origin(), "update", &["other-test"], 261)
                .unwrap();
            manager
                .control
                .lock_for_tests()
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                     VALUES ('u9', 'api', 'dfisenko', 'update', 'received', 262)",
                    [],
                )
                .unwrap();
        }
        (manager.decide_remake(&zone), first)
    };
    for (case, count) in [
        ("lost", 9),
        ("waiting", 9),
        ("other zone", 1),
        ("missing", 1),
        ("no zone, missing", 9),
        ("no zone, own file", 9),
        ("no zone, other journal", 9),
        ("zero id", 1),
    ] {
        let (decided, first) = decide(case);
        let RemakeDecision::Remake(remake) = decided.unwrap() else {
            panic!("{case}: a remake is decided");
        };
        assert_eq!(remake.from, Some(first), "{case}");
        assert_eq!(remake.gone, Gone::PastTheFloor { count }, "{case}");
        let waiting = match case {
            "waiting" => vec![id("u0"), id("u9")],
            _ => Vec::new(),
        };
        assert_eq!(remake.waiting, waiting, "{case}");
    }
    for (case, words) in [
        ("replays", "does not stop it"),
        ("missing and empty", "serves its files"),
        ("no zone", "with no zone"),
        ("not held", "holds no zone"),
        ("unsettled", "settles it first"),
        ("pending", "pending.jnl"),
        ("not a directory", "not a directory"),
        #[cfg(unix)]
        ("a link to nothing", "link to nothing"),
    ] {
        let error = decide(case).0.expect_err("refused");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        assert!(error.to_string().contains(words), "{case}: {error}");
    }
}

/// A read of the ledger that fails inside the reading of the start is no stop for its journal
/// to a remake, which answers it as unreadable, with the reason that the start gives. The
/// cases are the highest sequences of a journal that replays, and the zones of a waiting
/// command where the journal is missing.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_remake() {
    for case in ["highest", "waiting"] {
        let dir = match case {
            "highest" => marked().0,
            _ => {
                let (dir, manager, _live) = serving();
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let revision = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                    .unwrap();
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &header).unwrap());
                manager.control.record_in_place(header.id.octets()).unwrap();
                manager
                    .control
                    .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
                    .unwrap();
                std::fs::remove_file(journal(&dir)).unwrap();
                dir
            }
        };
        let manager = stopped(&dir);
        let table = match case {
            "highest" => "journal_highest",
            _ => "command_zones",
        };
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("DROP TABLE {table}"))
            .unwrap();
        let error = manager
            .decide_remake(&example_test())
            .expect_err("the ledger cannot say");
        assert!(
            matches!(error, JournalCommandError::Unreadable(_)),
            "{case}: {error}"
        );
        let words = match case {
            "highest" => "the ledger cannot say where the journal ends",
            _ => "a waiting command can have written to it",
        };
        assert!(error.to_string().contains(words), "{case}: {error}");
    }
}

/// The reading of the start of zone `example-test`, as `decide_remake` runs it.
fn reading_of(manager: &ConfigManager) -> Result<OneReplay, Stop> {
    let revision = manager.generations.current().unwrap().unwrap();
    let snapshot = super::super::tests::served_of(manager, revision);
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let zones = manager.roots.state.path.join(crate::zones::DIR);
    manager.replay_one(
        &zones,
        &served,
        ZoneRecord::in_generation(&record, &example_test()),
        revision,
        ReadFor::Start,
    )
}

/// A stop that comes after a read of the ledger that failed is a failure, not a stop for the
/// journal. A cut made after the marks replays, and with the links unread, the rules without
/// an anchor would read it as a journal that does not hold its marks. A marked zone with no
/// file and no ledger is lost for the start, and a journal with no first revision whose
/// highest sequence is unread is past its end. A journal lost past its end stays a stop for
/// the journal where only the waiting commands are unread, because they decide nothing there.
#[cfg(debug_assertions)]
#[test]
fn a_stop_after_a_failed_read_of_the_ledger_is_a_failure() {
    let failed = |stop: Option<Stop>| matches!(stop, Some(Stop::Failed(_)));
    // A cut of journal 1 at 2, which holds 1 and 2, made after a generation marked 1.
    let (dir, first) = marked();
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .submit_update(command("u2", add("b", 2)), 260)
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut {
            at: 2,
            from: zone::journal::JournalId::new(first),
        }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut { from: first, at: 2 },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    for (transaction, _) in &reading.transactions {
        kept.append(transaction).unwrap();
    }
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    drop(manager);
    let manager = stopped(&dir);
    assert!(reading_of(&manager).is_ok(), "the cut replays");
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "links unread");

    // A marked zone with no file and no ledger.
    let (dir, _) = marked();
    std::fs::remove_file(journal(&dir)).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "no ledger");

    // A journal with no first revision, whose highest sequence is unread.
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let manager = stopped(&dir);
    assert!(reading_of(&manager).is_ok(), "the zone serves its files");
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_highest")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "highest unread");

    // A header cut short of a marked zone, with no ledger to say whether it is in place.
    let (dir, _) = marked();
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &whole[..3]).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
        .unwrap();
    assert!(
        failed(reading_of(&manager).err()),
        "a header cut short, no ledger"
    );

    // A marked journal past its end, with the links unread: a stop after the chain failed.
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = x'{}';
             DROP TABLE journal_links",
            first
                .iter()
                .map(|octet| format!("{octet:02x}"))
                .collect::<String>()
        ))
        .unwrap();
    assert!(
        failed(reading_of(&manager).err()),
        "past its end, links unread"
    );

    // A journal that reads and replays, and that cannot be opened for its appends.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _) = marked();
        std::fs::set_permissions(journal(&dir), std::fs::Permissions::from_mode(0o444)).unwrap();
        let manager = stopped(&dir);
        assert!(failed(reading_of(&manager).err()), "read-only");
        let error = manager
            .decide_remake(&example_test())
            .expect_err("a file that cannot be opened decides no remake");
        assert!(
            matches!(error, JournalCommandError::Unreadable(_)),
            "{error}"
        );
    }

    // Missing, in place, and waited for, with a ledger that reads: a stop for the journal.
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    drop(Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    manager
        .control
        .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    drop(manager);
    assert!(
        matches!(reading_of(&stopped(&dir)).err(), Some(Stop::Journal(_))),
        "waited for"
    );

    // Lost past its end, with the waiting commands unread.
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
        .unwrap();
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    ledger.execute_batch("DROP TABLE command_zones").unwrap();
    drop(ledger);
    assert!(
        matches!(reading_of(&manager).err(), Some(Stop::Journal(_))),
        "lost past its end"
    );
}

/// A file whose header has the id of zeros does not read: no generation marks it, the start
/// stops the zone, no update appends to it, and a remake replaces none. Review found such a
/// header marked by a generation, appended to by an update, and named as the journal that a
/// remake replaces, which the ledger refuses.
#[test]
fn a_header_with_the_id_of_zeros_does_not_read() {
    let (dir, manager, _live) = serving();
    let zeros = Header {
        zone: example_test(),
        id: zone::journal::JournalId::new([0; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    zeros.write(&mut bytes);
    std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    generation(&manager, "note", note(), 150);
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    // The generation lists the zone, because nothing says which transactions its files hold.
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(
        record
            .journals
            .iter()
            .all(|marks| marks.base.journal != [0; 16] && marks.head.journal != [0; 16]),
        "{:?}",
        record.journals
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("does not read"),
        "{:?}",
        replayed.stopped
    );
    assert!(
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .is_err()
    );
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
    drop(manager);
    let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake is decided");
    };
    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
}

/// The count of a remake reads the pairs that the lost rule reads. For a cut, the
/// point of the cut counts: journal 1 holds 1 to 3, a generation marks its head at 1, and a
/// cut at 2 that holds 1 and 2 goes missing, so 2 known transactions are gone. For a remake
/// whose journal knows sequence 2, a pair of the journal behind the remake does not count.
#[cfg(debug_assertions)]
#[test]
fn the_count_of_a_remake_reads_the_cut_point_and_no_pair_behind_a_remake() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "n1", note_at("one"), 250);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .submit_update(command("u2", add("b", 2)), 260)
        .unwrap();
    manager
        .submit_update(command("u3", add("c", 3)), 261)
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 2,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    kept.append(&reading.transactions[0].0).unwrap();
    kept.append(&reading.transactions[1].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake of the missing cut is decided");
    };
    assert_eq!(remake.from, Some(cut.id.octets()));
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });

    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let first = ledger.replacement(remake).unwrap();
    let Some(state::Replacement::Remake { from: Some(first) }) = first else {
        panic!("the remake replaces journal 1");
    };
    let highest = |journal: [u8; 16], sequence: u64| {
        ledger
            .lock_for_tests()
            .execute(
                &format!(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {sequence})
                     ON CONFLICT (journal) DO UPDATE SET sequence = {sequence}"
                ),
                [journal.as_slice()],
            )
            .unwrap();
    };
    highest(remake, 2);
    highest(first, 9);
    drop(ledger);
    let RemakeDecision::Remake(decided) = stopped(&dir).decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake of the lost remake is decided");
    };
    assert_eq!(decided.from, Some(remake));
    assert_eq!(decided.gone, Gone::PastTheFloor { count: 2 });
}

/// A zone with no anchor takes a remake. It replaces the journal of the zone that
/// the file holds, or else the last journal that the ledger records for the zone, where that
/// has no link out, and names the highest sequence that the ledger knows of it. A zone that
/// never had a journal replaces none. A journal that the ledger records with no zone is
/// replaced where the file holds it with a header of this zone. Under the header of another
/// zone, it is no journal of this zone, and the remake replaces none.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_no_anchor_replaces_its_last_journal() {
    for case in [
        "no journal",
        "in the file",
        "missing",
        "no zone",
        "no zone, other file",
    ] {
        let (dir, manager, _live) = serving();
        let made_under = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 150);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let journal_id = header.id.octets();
        if case != "no journal" {
            // Made under the revision before the running one, so the zone has no anchor.
            manager
                .control
                .record_journal(journal_id, "example-test", 0, [0; 32], made_under)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(journal_id).unwrap();
            manager
                .control
                .lock_for_tests()
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 4)",
                    [journal_id.as_slice()],
                )
                .unwrap();
        }
        match case {
            "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
            "no zone" | "no zone, other file" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [journal_id.as_slice()],
                    )
                    .unwrap();
            }
            _ => {}
        }
        if case == "no zone, other file" {
            // The file holds the journal under the header of another zone.
            let other = Header {
                zone: zone::ZoneId::new("other-test").unwrap(),
                ..header.clone()
            };
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &other).unwrap());
            std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
        }
        drop(manager);
        let decided = stopped(&dir).decide_remake(&example_test());
        let gone = Gone::Replaced {
            journal: journal_id,
            highest: Some(4),
        };
        match case {
            "no journal" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            "no zone, other file" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            _ => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!(remake.from, Some(journal_id), "{case}");
                assert_eq!(remake.gone, gone, "{case}");
            }
        }
    }
}

/// With no anchor, the journal that the file holds comes before the last journal that the
/// ledger records, where it has no link out. Journals a and b are recorded under the
/// revision before the running one, and the file holds a. Where b is no link of a, the remake
/// replaces a, a damaged a too, and names the commands that wait for the zone. So does a where
/// the ledger holds no row of it. Where b replaces a, a has a link out, and the remake replaces
/// b. A file whose header has the id of zeros or names another zone, or whose journal the
/// ledger records for another zone, names no journal of this zone, and the remake replaces b.
#[test]
fn a_zone_with_no_anchor_replaces_the_journal_in_its_file_first() {
    for case in [
        "open",
        "damaged",
        "no row",
        "linked",
        "zero id",
        "other zone row",
        "other zone file",
    ] {
        let (dir, manager, _live) = serving();
        let made_under = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 150);
        let a = match case {
            "zero id" => zone::journal::JournalId::new([0; 16]),
            _ => new_id(),
        };
        let b = new_id().octets();
        let zone_of_a = match case {
            "other zone row" => "other-test",
            _ => "example-test",
        };
        if !matches!(case, "zero id" | "no row") {
            manager
                .control
                .record_journal(a.octets(), zone_of_a, 0, [0; 32], made_under)
                .unwrap();
        }
        if case == "linked" {
            manager
                .control
                .record_replacement(
                    b,
                    "example-test",
                    0,
                    [0; 32],
                    made_under,
                    state::Replacement::Remake {
                        from: Some(a.octets()),
                    },
                    state::FreezeRead::Unread,
                )
                .unwrap();
        } else {
            manager
                .control
                .record_journal(b, "example-test", 0, [0; 32], made_under)
                .unwrap();
        }
        let header = Header {
            zone: match case {
                "other zone file" => zone::ZoneId::new("other-test").unwrap(),
                _ => example_test(),
            },
            id: a,
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        if case == "zero id" {
            // Written by hand, because the writer refuses a header it cannot read back.
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::write(journal(&dir), &bytes).unwrap();
        } else {
            drop(Journal::create(&zones, &header).unwrap());
        }
        if case == "other zone file" {
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
        }
        if case == "damaged" {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(journal(&dir))
                .unwrap();
            std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
        }
        if case == "open" {
            manager
                .control
                .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 160)
                .unwrap();
            manager
                .control
                .record_without_revision(&id("u8"), &origin(), "update", &["other-test"], 161)
                .unwrap();
        }
        drop(manager);
        let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
        else {
            panic!("{case}: a remake is decided");
        };
        let from = match case {
            "open" | "damaged" | "no row" => a.octets(),
            _ => b,
        };
        assert_eq!(remake.from, Some(from), "{case}");
        if case == "no row" {
            let gone = Gone::Replaced {
                journal: from,
                highest: None,
            };
            assert_eq!(remake.gone, gone, "{case}");
        }
        let waiting = match case {
            "open" => vec![id("u0")],
            _ => Vec::new(),
        };
        assert_eq!(remake.waiting, waiting, "{case}");
    }
}

/// A remake of a lost marked journal: decided and made with the server stopped, as the command
/// runs it. `last` stops after that step, as a crash would. Gives the decision.
fn remake_lost(dir: &tempfile::TempDir, name: &str, last: u8) -> RemakeDecision {
    let manager = stopped(dir);
    let decided = manager.decide_remake(&example_test()).unwrap();
    if let RemakeDecision::Remake(remake) = &decided {
        // A command of the command line records the user, as the other commands do.
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = id(name);
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            summary: "zone journal remake example-test",
            now: 500,
        };
        manager.make_remake_through(remake, &command, last).unwrap();
    }
    decided
}

/// The audit rows of the remake commands.
#[cfg(debug_assertions)]
fn remake_rows(dir: &tempfile::TempDir) -> i64 {
    stopped(dir)
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE summary = 'zone journal remake example-test'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// A remake that a crash stops after each step of the order of a new journal is finished by the
/// next run of the command, or by a start and then the command where the start stops the zone,
/// with one audit row. The zone then takes an update. After step 1 the `.new` is no recorded
/// journal, so the next run moves it aside and makes the remake again. After step 2 or 3 the
/// next run puts the recorded remake in place, and after step 4 it records it in place.
#[cfg(debug_assertions)]
#[test]
fn a_remake_stopped_after_each_step_is_finished_with_one_row() {
    for last in 1..=4 {
        for then in ["again", "start"] {
            let (dir, first) = marked();
            stopped(&dir)
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                    [first.as_slice()],
                )
                .unwrap();
            let case = format!("after step {last}, {then}");
            assert!(matches!(
                remake_lost(&dir, "remake-1", last),
                RemakeDecision::Remake(_)
            ));
            if then == "start" {
                // After step 1 the start reads the lost zone as before, and after step 2 the
                // file holds the journal that the recorded remake replaced: both stop the zone.
                // From step 3 on it serves it.
                let (_manager, _live, replayed) = restarted(&dir);
                assert_eq!(replayed.stopped.len(), usize::from(last < 3), "{case}");
            }
            let decided = remake_lost(&dir, "remake-2", 5);
            if last == 1 {
                assert!(matches!(decided, RemakeDecision::Remake(_)), "{case}");
            } else {
                assert!(
                    matches!(decided, RemakeDecision::Finished { .. }),
                    "{case}: {decided:?}"
                );
            }
            assert_eq!(remake_rows(&dir), 1, "{case}");
            // The command leaves its journal in place and recorded so, with no `.new`.
            let bytes = std::fs::read(journal(&dir)).unwrap();
            let (header, _) = Header::read(&bytes).unwrap();
            let row = stopped(&dir).control.journal(header.id.octets()).unwrap();
            assert!(row.is_some_and(|row| row.remake && row.in_place), "{case}");
            assert!(
                !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                "{case}"
            );
            let (manager, _live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "{case}: {:?}",
                replayed.stopped
            );
            manager
                .submit_update(command("u2", add("b", 2)), 600)
                .unwrap();
            let place = manager.control.places_of(&id("u2")).unwrap()[0].journal;
            assert_ne!(place, first, "{case}: the update goes to the remake");
        }
    }
}

/// The remake names the journal it replaces in its header, and moves the old file aside only
/// where there is one: a lost journal in place goes to `updates.jnl.replaced`, and a missing
/// one leaves no such file.
#[cfg(debug_assertions)]
#[test]
fn a_remake_links_from_its_journal_and_moves_aside_only_a_file() {
    for missing in [false, true] {
        let (dir, first) = marked();
        stopped(&dir)
            .control
            .lock_for_tests()
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [first.as_slice()],
            )
            .unwrap();
        if missing {
            std::fs::remove_file(journal(&dir)).unwrap();
        }
        let manager = stopped(&dir);
        let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap() else {
            panic!("missing {missing}: a remake is decided");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let command = state::JournalCommand {
            id: &id("remake-1"),
            origin: &origin,
            summary: "zone journal remake example-test",
            now: 500,
        };
        let made = manager.make_remake(remake, &command).unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (header, _) = Header::read(&bytes).unwrap();
        assert_eq!(header.id.octets(), made, "missing {missing}");
        assert_eq!(
            header.replacement,
            Some(zone::journal::Replacement::Remake {
                from: Some(zone::journal::JournalId::new(first))
            }),
            "missing {missing}"
        );
        let replaced = journal(&dir).with_file_name(format!("{FILE}.replaced"));
        assert_eq!(replaced.exists(), !missing, "missing {missing}");
        if !missing {
            let old = std::fs::read(&replaced).unwrap();
            assert_eq!(Header::read(&old).unwrap().0.id.octets(), first);
        }
    }
}

/// A remake with no journal to replace, which a crash left in `updates.jnl.new` after its row,
/// is finished by the next run, which answers that the work is done: the ledger reads it as a
/// remake of none, though no link names it.
#[cfg(debug_assertions)]
#[test]
fn a_remake_of_none_left_in_its_new_file_is_finished() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 2) else {
        panic!("a zone with no anchor takes a remake");
    };
    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
    assert!(matches!(
        remake_lost(&dir, "remake-2", 5),
        RemakeDecision::Finished { .. }
    ));
    assert_eq!(remake_rows(&dir), 1);
}

/// A crash at step 2, a start and an update: the start stops the zone, the update finishes
/// the remake and is refused for the stop, the next start serves the zone, and the next run
/// of the command is refused, because the start does not stop it. One row stays.
#[cfg(debug_assertions)]
#[test]
fn an_update_that_finishes_a_remake_leaves_the_command_nothing_to_do() {
    let (dir, first) = marked();
    stopped(&dir)
        .control
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    assert!(matches!(
        remake_lost(&dir, "remake-1", 2),
        RemakeDecision::Remake(_)
    ));
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let error = manager
        .submit_update(command("u2", add("b", 2)), 600)
        .expect_err("the zone is stopped");
    assert!(error.to_string().contains("stopped"), "{error}");
    assert!(
        !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
        "the update finished the remake"
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    drop(manager);
    let error = stopped(&dir)
        .decide_remake(&example_test())
        .expect_err("the zone takes updates");
    assert!(error.to_string().contains("does not stop it"), "{error}");
    assert_eq!(remake_rows(&dir), 1);
}

/// A listed zone with no anchor takes a remake, and then takes updates past a generation and
/// a restart. An update after the remake is kept by a restart.
#[cfg(debug_assertions)]
#[test]
fn a_remade_listed_zone_takes_updates_past_a_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    assert!(matches!(remake.gone, Gone::Replaced { .. }), "{remake:?}");
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    manager
        .submit_update(command("u2", add("b", 2)), 600)
        .unwrap();
    drop(manager);
    drop(live);
    let (manager, live, _replayed) = restarted(&dir);
    assert!(serves(&live, "b"), "a restart keeps the update");
    generation(&manager, "note", note(), 650);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "b"));
    manager
        .submit_update(command("u3", add("c", 3)), 700)
        .unwrap();
    assert!(serves(&live, "c"));
    assert_eq!(remake_rows(&dir), 1);
}

/// A remake that an earlier run left past step 2 is finished first, and nothing is left to
/// do: a `.new` goes into place, and a file in place that the ledger does not
/// record in place is recorded.
#[test]
fn a_remake_left_by_an_earlier_run_is_finished_by_the_next() {
    for left in ["new", "placed"] {
        let (dir, remake, ledger) = remade(false, |zones, header, _| match left {
            "new" => Journal::write_new(zones, header).unwrap(),
            _ => drop(Journal::create(zones, header).unwrap()),
        });
        drop(ledger);
        let manager = stopped(&dir);
        assert_eq!(
            manager.decide_remake(&example_test()).unwrap(),
            RemakeDecision::Finished { journal: remake },
            "{left}"
        );
        assert!(
            manager.control.journal(remake).unwrap().unwrap().in_place,
            "{left}"
        );
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(journal(&dir).exists() && !new.exists(), "{left}");
    }
}

/// What an earlier writer left that is no remake is finished, and the decision goes on:
/// a first journal left in `.new`, or in place and recorded out of place, is put
/// and recorded in place, and the zone, which replays, is refused. A remake left in place or
/// in `.new` whose file is damaged after its header, or one that is lost, is no finished
/// remake: the start stops the zone, and a remake of it is decided. A zone with no anchor and
/// no journal decides a remake that replaces none.
#[cfg(debug_assertions)]
#[test]
fn what_is_left_and_no_finished_remake_goes_on_to_the_decision() {
    for case in [
        "new",
        "placed",
        "damaged",
        "new, damaged",
        "placed, lost",
        "no anchor",
    ] {
        let (dir, journal_id) = match case {
            "damaged" | "new, damaged" | "placed, lost" => {
                let (dir, remake, ledger) = remade(false, |zones, header, _| match case {
                    "new, damaged" => Journal::write_new(zones, header).unwrap(),
                    _ => drop(Journal::create(zones, header).unwrap()),
                });
                let file = match case {
                    "new, damaged" => journal(&dir).with_file_name(format!("{FILE}.new")),
                    _ => journal(&dir),
                };
                if case == "placed, lost" {
                    ledger
                        .lock_for_tests()
                        .execute(
                            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 9)",
                            [remake.as_slice()],
                        )
                        .unwrap();
                } else {
                    let mut file = std::fs::OpenOptions::new().append(true).open(file).unwrap();
                    std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
                }
                drop(ledger);
                (dir, remake)
            }
            _ => {
                let (dir, manager, _live) = serving();
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let revision = manager.generations.current().unwrap().unwrap();
                let zones = dir.path().join("state").join(crate::zones::DIR);
                if case != "no anchor" {
                    manager
                        .control
                        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                        .unwrap();
                }
                match case {
                    "new" => Journal::write_new(&zones, &header).unwrap(),
                    "placed" => drop(Journal::create(&zones, &header).unwrap()),
                    _ => {}
                }
                (dir, header.id.octets())
            }
        };
        let manager = stopped(&dir);
        let decided = manager.decide_remake(&example_test());
        match case {
            "damaged" | "new, damaged" | "placed, lost" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!(remake.from, Some(journal_id), "{case}");
                // A damaged file is no header that the start reads, so it is not recorded in
                // place. A `.new` and a whole header are.
                let row = manager.control.journal(journal_id).unwrap().unwrap();
                assert_eq!(row.in_place, case != "damaged", "{case}");
            }
            "no anchor" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            _ => {
                let error = decided.expect_err("the zone replays");
                assert!(
                    error.to_string().contains("does not stop it"),
                    "{case}: {error}"
                );
                let row = manager.control.journal(journal_id).unwrap().unwrap();
                assert!(row.in_place, "{case}");
                assert!(journal(&dir).exists(), "{case}");
            }
        }
    }
}

/// A remake that stopped after step 2, recorded with its link and left in `updates.jnl.new`,
/// is finished by the next update, which makes no second remake and appends to it.
/// The zone is marked, so the current journal of the chain is the remake.
#[cfg(debug_assertions)]
#[test]
fn a_remake_left_in_its_new_file_is_finished_by_the_next_update() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, _live, _replayed) = restarted(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    let remake = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Remake {
            from: Some(header.id),
        }),
    };
    Journal::write_new(&zones, &remake).unwrap();
    manager
        .control
        .record_replacement(
            remake.id.octets(),
            "example-test",
            0,
            [0; 32],
            running,
            state::Replacement::Remake {
                from: Some(header.id.octets()),
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    assert_eq!(
        manager.control.places_of(&id("u1")).unwrap()[0].journal,
        remake.id.octets()
    );
    assert!(
        manager
            .control
            .journal(remake.id.octets())
            .unwrap()
            .unwrap()
            .in_place
    );
    let rows: i64 = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 2, "no second remake");
}

/// A marked zone whose journal holds transactions 1 to 3, marked at 0 and 3, with what `case`
/// leaves of its file: the last frame `damaged`, the last frame `short`, or the file whole.
/// Gives the id of the journal.
fn three(case: &str) -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    match case {
        "damaged" => *bytes.last_mut().unwrap() ^= 1,
        "short" => bytes.truncate(bytes.len() - 10),
        _ => {}
    }
    std::fs::write(journal(&dir), &bytes).unwrap();
    (dir, first)
}

/// Give the record of the running revision a base mark and a head mark of the zone in
/// `journal`, each a sequence and a checksum, in place of its marks or its entry as unmarked.
#[cfg(debug_assertions)]
fn set_marks(
    manager: &ConfigManager,
    journal: [u8; 16],
    base: (u64, [u8; 32]),
    head: (u64, [u8; 32]),
) {
    let revision = manager.generations.current().unwrap().unwrap();
    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    let mark = |(sequence, checksum)| crate::generation::JournalMark {
        journal,
        sequence,
        checksum,
    };
    record.journals = vec![crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark(base),
        head: mark(head),
    }];
    record.unmarked.retain(|zone| zone != "example-test");
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (record.to_bytes().unwrap(), i64::try_from(revision).unwrap()),
        )
        .unwrap();
}

/// A cut keeps no frame that the start stops the zone for again: a whole transaction that does
/// not replay, or a frame whose checksum differs from the head mark of the revision.
/// The point is the frame before it, and a point past it is refused and names it. The cut
/// journal then starts and takes updates.
#[test]
fn a_cut_keeps_no_frame_that_does_not_replay_or_differs_from_its_mark() {
    for (case, bad) in [("does not replay", 4), ("differs from a mark", 3)] {
        let (dir, first) = three("whole");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let frames: Vec<Transaction> = reading
            .transactions
            .iter()
            .map(|(transaction, _)| transaction.clone())
            .collect();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut again = Journal::create(&zones, &reading.header).unwrap();
        for transaction in &frames[..usize::try_from(bad).unwrap() - 1] {
            again.append(transaction).unwrap();
        }
        // Frame 3 again, at 4 with serials that do not follow, or at 3 at another time.
        let mut wrong = frames[2].clone();
        wrong.sequence = bad;
        match case {
            "does not replay" => {
                wrong.serial_before = wrong.serial_before.plus(7);
                wrong.serial_after = wrong.serial_after.plus(7);
            }
            _ => wrong.time += 1,
        }
        again.append(&wrong).unwrap();
        drop(again);
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!(
            (cut.from(), cut.at(), cut.gone()),
            (first, bad - 1, 1),
            "{case}"
        );
        let error = manager
            .decide_cut(&example_test(), Some(bad))
            .expect_err("past the last good frame");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        let words = format!("transaction {bad} {case}");
        assert!(error.to_string().contains(&words), "{case}: {error}");
        drop(manager);
        cut_starts_and_takes_updates(&dir, bad - 1, case);
    }
}

/// The first bad frame is the first in the order of the journal, whatever makes it bad: a frame
/// 2 that does not replay comes before a frame 3 that differs from the head mark. The cut folds
/// the frames before the first that differs, and the fold gives the error of the walk of the
/// frames one by one.
#[test]
fn a_cut_names_the_first_bad_frame_in_the_order_of_the_journal() {
    let (dir, first) = three("whole");
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let mut frames: Vec<Transaction> = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    frames[1].serial_before = frames[1].serial_before.plus(7);
    frames[1].serial_after = frames[1].serial_after.plus(7);
    frames[2].time += 1;
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut again = Journal::create(&zones, &reading.header).unwrap();
    for transaction in &frames {
        again.append(transaction).unwrap();
    }
    drop(again);
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.from(), cut.at(), cut.gone()), (first, 1, 2));
    let error = manager
        .decide_cut(&example_test(), Some(3))
        .expect_err("past the first bad frame");
    assert!(
        error.to_string().contains("transaction 2 does not replay"),
        "{error}"
    );
}

/// A journal of four frames, of which the second adds an alias where the first added an
/// address, the third removes the address, and the fourth differs from the head mark of the
/// running revision. Gives the directory and the id of the journal.
#[cfg(debug_assertions)]
fn mended_four() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
    ] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    drop(manager);
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let mut frames: Vec<Transaction> = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    let address = frames[0]
        .added
        .iter()
        .find(|added| added.record.record_type() == dns_proto::RecordType::A)
        .unwrap()
        .record
        .clone();
    let alias = dns_proto::Record {
        rdata: dns_proto::RData::Cname(dns_proto::Name::from_text("b.example.test").unwrap()),
        ..address.clone()
    };
    frames[1]
        .added
        .retain(|added| added.record.record_type() == dns_proto::RecordType::SOA);
    frames[1].added.push(zone::journal::Added {
        record: alias,
        refreshed: None,
        how: zone::journal::Addition::New,
    });
    frames[2].removed.push(zone::journal::Removed {
        record: address,
        how: zone::journal::Removal::Deleted,
    });
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut again = Journal::create(&zones, &reading.header).unwrap();
    for transaction in &frames {
        again.append(transaction).unwrap();
    }
    drop(again);
    set_marks(&stopped(&dir), first, (0, [0; 32]), (4, [9; 32]));
    (dir, first)
}

/// A run that breaks a rule and mends it is good for a cut too, as for a start, where the whole
/// prefix that the cut keeps folds. The cut keeps frames 1 to 3 of [`mended_four`] and drops
/// frame 4: the walk one by one cut at 1. A point inside the repair, at 2, is refused, because
/// the prefix up to it ends at the break. The cut is made, whole or after a crash past its step
/// 2 and a second run, and a start serves the mended zone: the alias at `a`, and no address
/// there.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_a_run_that_breaks_a_rule_and_mends_it() {
    for last in [5, 2] {
        let case = format!("the cut through step {last}");
        let (dir, first) = mended_four();
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!((cut.from(), cut.at(), cut.gone()), (first, 3, 1), "{case}");
        let error = manager
            .decide_cut(&example_test(), Some(2))
            .expect_err("a point inside the repair");
        assert!(
            error
                .to_string()
                .contains("transaction 2 of zone example-test does not replay"),
            "{case}: {error}"
        );
        drop(manager);
        assert!(matches!(
            cut_at(&dir, None, "cut-1", last),
            CutDecision::Cut(_)
        ));
        if last < 5 {
            let finished = cut_at(&dir, None, "cut-2", 5);
            assert!(
                matches!(finished, CutDecision::Finished { at: 3, .. }),
                "{case}: {finished:?}"
            );
        }
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{case}: {:?}",
            replayed.stopped
        );
        assert_eq!(replayed.replayed, [(example_test(), 3)], "{case}");
        let a = dns_proto::Name::from_text("a.example.test").unwrap();
        let served = live.load();
        let zone = served
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap();
        assert!(
            matches!(
                zone.look_up(&a, dns_proto::RecordType::A),
                zone::Found::Alias(_)
            ),
            "{case}: a is the alias"
        );
        assert!(
            zone.holds()
                .all(|record| record.name != a
                    || record.record_type() == dns_proto::RecordType::CNAME),
            "{case}: a holds no address"
        );
    }
}

/// The last whole frame counts where nothing else knows it: a journal of a zone that no
/// revision marks, damaged after frame 2, whose highest sequences the ledger lost. A cut at 1
/// drops frame 2.
#[cfg(debug_assertions)]
#[test]
fn the_last_whole_frame_alone_gives_the_count() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DELETE FROM journal_highest")
        .unwrap();
    let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), Some(1)).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.gone()), (1, 1));
}

/// A cut of a zone that the start stopped reads the zone at its files. The stopped zone of the
/// live set keeps its name alone, and no frame replays onto it. Frames 1 and 2 replay onto the
/// files, and frame 3 is damaged.
#[test]
fn a_cut_of_a_stopped_zone_starts_from_its_files() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let held = live.load();
    let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
    let zone = zone.expect("the zone, stopped");
    assert_eq!((zone.stopped().is_some(), zone.records()), (true, 0));
    let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), Some(2)).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!(cut.at(), 2);
}

/// The cut keeps the header base of the file where the floor is above it. A real generation
/// marks no base above the header base, because only a prune or a base transaction moves it,
/// and neither is built. So the files of the zone are made to hold transaction 1, as the export
/// of the zone after it, and the running record is marked at 1 and 3. Frame 2 replays onto
/// those files, and frame 3 is damaged, so the point is 2.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_the_header_base_where_the_floor_is_above_it() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let after_one = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .export();
    for (name, label, last) in [("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 210)
            .unwrap();
    }
    let records = super::super::tests::replace("zones/example-test/records.zone", &after_one);
    generation(&manager, "records", records, 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let manager = stopped(&dir);
    let checksum = |n: usize| reading.transactions[n].1;
    set_marks(&manager, first, (1, checksum(0)), (3, checksum(2)));
    let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!(
        (
            cut.from(),
            cut.at(),
            cut.base(),
            cut.base_checksum(),
            cut.gone()
        ),
        (first, 2, 0, [0; 32], 1)
    );
}

/// A cut is decided at the last whole frame of the file where no point is given: the frame
/// before the damage, or the last frame of a journal that ends short. It keeps the
/// header base of the current journal, counts the known transactions past its point, and
/// names the commands that wait for the zone. A row with no zone takes the zone of the header
/// of its file, and its base matches the header, so the check of the base passes it.
#[cfg(debug_assertions)]
#[test]
fn a_cut_is_decided_at_the_last_whole_frame_and_counts_what_it_drops() {
    for (case, at, point, gone) in [
        ("damaged", None, 2, 1),
        ("short", None, 2, 1),
        ("damaged", Some(1), 1, 2),
        ("damaged", Some(0), 0, 3),
        ("no zone", None, 2, 1),
        ("waiting", None, 2, 1),
    ] {
        let (dir, first) = three(match case {
            "short" => case,
            _ => "damaged",
        });
        let manager = stopped(&dir);
        if case == "no zone" {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journals SET zone = NULL WHERE journal = ?1",
                    [first.as_slice()],
                )
                .unwrap();
        }
        if case == "waiting" {
            for (name, zone) in [("u0", "example-test"), ("u8", "other-test")] {
                manager
                    .control
                    .record_without_revision(&id(name), &origin(), "update", &[zone], 260)
                    .unwrap();
            }
        }
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), at).unwrap() else {
            panic!("{case}: a cut is decided");
        };
        let revision = manager.generations.current().unwrap().unwrap();
        assert_eq!(
            (
                cut.zone().clone(),
                cut.revision(),
                cut.from(),
                cut.base(),
                cut.base_checksum()
            ),
            (example_test(), revision, first, 0, [0; 32]),
            "{case}"
        );
        assert_eq!((cut.at(), cut.gone()), (point, gone), "{case}");
        let waiting = match case {
            "waiting" => vec![id("u0")],
            _ => Vec::new(),
        };
        assert_eq!(cut.waiting(), waiting.as_slice(), "{case}");
    }
}

/// A cut is refused, and names the remake, for a zone with no anchor, a missing file, a file
/// whose header does not read, a file that holds another journal or a journal of another zone,
/// a header base that the ledger does not keep, a file that does not hold the floor, a bad
/// frame below the floor, and a point below the floor. A point past the last whole
/// frame names that frame, or the base where no frame is whole. A row with no zone whose file
/// names another zone, and a zone that the start does not stop for its journal, are refused
/// with no remake, because the remake refuses them too: a journal that replays, and one missing
/// that the next update makes again. The refusals that every journal command shares hold too,
/// such as a `pending.jnl`.
#[cfg(debug_assertions)]
#[test]
fn a_cut_is_refused_where_its_journal_or_its_point_cannot_take_it() {
    let header = |zone: &str, id: [u8; 16], base: u64, base_checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new(zone).unwrap(),
        id: zone::journal::JournalId::new(id),
        base,
        base_checksum,
        replacement: None,
    };
    let write = |dir: &tempfile::TempDir, header: Header| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        std::fs::write(journal(dir), &bytes).unwrap();
    };
    for (case, at, words) in [
        ("no anchor", None, "has no anchor"),
        ("missing", None, "has no journal file"),
        ("header", None, "does not read"),
        ("other journal", None, "and the current journal is"),
        ("other zone", None, "holds a journal of zone other-test"),
        ("no zone", None, "stands in place of the journal"),
        ("base", None, "which its files start from"),
        ("base below the ledger", None, "the ledger keeps base 2"),
        ("base checksum", None, "holds base 2 with another checksum"),
        ("mark below the base", None, "below the base 2 of the file"),
        ("floor", None, "which its files start from"),
        ("bad below the floor", None, "differs from a mark"),
        ("below the floor", Some(1), "is below the floor"),
        ("no frame", Some(3), "no whole frame past its base 2"),
        ("past the last", Some(3), "whole frames up to transaction 2"),
        ("pending", None, "pending.jnl"),
        ("replays", Some(1), "does not stop it"),
        ("missing and empty", None, "serves its files"),
    ] {
        let (dir, first) = match case {
            "no anchor"
            | "below the floor"
            | "no frame"
            | "missing and empty"
            | "base"
            | "base below the ledger"
            | "base checksum"
            | "mark below the base" => {
                let (dir, manager, _live) = serving();
                let mut made_id = [0; 16];
                if case != "no anchor" {
                    // A journal in place, made under the running revision, whose base in the
                    // ledger is the anchor and the floor. Where that base is 2, the ledger
                    // knows sequence 5, so the journal is lost.
                    let (row, file) = match case {
                        "below the floor" | "no frame" | "mark below the base" => {
                            ((2, [7; 32]), (2, [7; 32]))
                        }
                        "base" => ((0, [0; 32]), (2, [7; 32])),
                        "base below the ledger" => ((2, [7; 32]), (1, [6; 32])),
                        "base checksum" => ((2, [7; 32]), (2, [8; 32])),
                        _ => ((0, [0; 32]), (0, [0; 32])),
                    };
                    let made = header("example-test", new_id().octets(), file.0, file.1);
                    let revision = manager.generations.current().unwrap().unwrap();
                    let journal_id = made.id.octets();
                    manager
                        .control
                        .record_journal(journal_id, "example-test", row.0, row.1, revision)
                        .unwrap();
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &made).unwrap());
                    manager.control.record_in_place(journal_id).unwrap();
                    if row.0 == 2 {
                        manager
                            .control
                            .lock_for_tests()
                            .execute(
                                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 5)",
                                [journal_id.as_slice()],
                            )
                            .unwrap();
                    }
                    made_id = journal_id;
                }
                (dir, made_id)
            }
            "replays" => three("whole"),
            _ => three("damaged"),
        };
        let manager = stopped(&dir);
        match case {
            "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
            "header" => std::fs::write(journal(&dir), b"not a journal").unwrap(),
            "other journal" => write(&dir, header("example-test", new_id().octets(), 0, [0; 32])),
            "other zone" => write(&dir, header("other-test", new_id().octets(), 0, [0; 32])),
            "no zone" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                write(&dir, header("other-test", first, 0, [0; 32]));
            }
            // A base mark at frame 2 with another checksum, so the file does not hold the
            // floor. Or a base mark at frame 2 and a head mark at frame 1 with another
            // checksum, a bad frame below the floor.
            "floor" | "bad below the floor" => {
                let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
                let at = |n: usize| reading.transactions[n].1;
                match case {
                    "floor" => set_marks(&manager, first, (2, [9; 32]), (3, [9; 32])),
                    _ => set_marks(&manager, first, (2, at(1)), (1, [9; 32])),
                }
            }
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            // Marks at the base 2 and below it, at 1, which the file does not hold.
            "mark below the base" => set_marks(&manager, first, (2, [7; 32]), (1, [9; 32])),
            _ => {}
        }
        let error = manager
            .decide_cut(&example_test(), at)
            .expect_err("refused");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        let error = error.to_string();
        assert!(error.contains(words), "{case}: {error}");
        let remake = !matches!(
            case,
            "past the last" | "no frame" | "pending" | "replays" | "missing and empty" | "no zone"
        );
        assert_eq!(
            error.contains("tadoru zone journal remake example-test"),
            remake,
            "{case}: {error}"
        );
    }
}

/// A read of the ledger that fails inside the reading of the start decides no cut, and
/// answers it as unreadable, with the reason that the start gives.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_cut() {
    let (dir, _) = three("short");
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_highest")
        .unwrap();
    let error = manager
        .decide_cut(&example_test(), None)
        .expect_err("the ledger cannot say");
    assert!(
        matches!(error, JournalCommandError::Unreadable(_)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("cannot say where the journal ends"),
        "{error}"
    );
}

/// A cut that an earlier run left past step 2 is finished first, and nothing is left to do:
/// a `.new` goes into place, and a file in place that the ledger does not record
/// in place is recorded. A remake reads it as no work of its own, and a second cut is refused,
/// because the start does not stop the zone.
#[test]
fn a_cut_left_by_an_earlier_run_is_finished_by_the_next() {
    for left in ["new", "placed"] {
        let (dir, first) = marked();
        let manager = stopped(&dir);
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let at = match left {
            "new" => 0,
            _ => 1,
        };
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at,
                from: zone::journal::JournalId::new(first),
            }),
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut { from: first, at },
                state::FreezeRead::Unread,
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        match left {
            "new" => Journal::write_new(&zones, &cut).unwrap(),
            _ => {
                let mut kept = Journal::create(&zones, &cut).unwrap();
                kept.append(&reading.transactions[0].0).unwrap();
            }
        }
        // The finished cut answers with its own point, whatever point this run asks for.
        assert_eq!(
            manager.decide_cut(&example_test(), Some(0)).unwrap(),
            CutDecision::Finished {
                journal: cut.id.octets(),
                at
            },
            "{left}"
        );
        assert!(
            manager
                .control
                .journal(cut.id.octets())
                .unwrap()
                .unwrap()
                .in_place,
            "{left}"
        );
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(journal(&dir).exists() && !new.exists(), "{left}");
        let error = manager
            .decide_remake(&example_test())
            .expect_err("the cut replays");
        assert!(
            error.to_string().contains("does not stop it"),
            "{left}: {error}"
        );
        let error = manager
            .decide_cut(&example_test(), None)
            .expect_err("the cut replays");
        assert!(
            error.to_string().contains("does not stop it"),
            "{left}: {error}"
        );
    }
}

/// A cut of zone `example-test` at `at`, or at its default point, decided and made with the
/// server stopped, as the command runs it. `last` stops after that step, as a crash would.
/// Gives the decision.
fn cut_at(dir: &tempfile::TempDir, at: Option<u64>, name: &str, last: u8) -> CutDecision {
    let manager = stopped(dir);
    let decided = manager.decide_cut(&example_test(), at).unwrap();
    if let CutDecision::Cut(cut) = &decided {
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = id(name);
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            summary: "zone journal cut example-test",
            now: 500,
        };
        manager.make_cut_through(cut, &command, last).unwrap();
    }
    decided
}

/// The audit rows of the cut commands.
#[cfg(debug_assertions)]
fn cut_rows(dir: &tempfile::TempDir) -> i64 {
    stopped(dir)
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE summary = 'zone journal cut example-test'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Cut the journal of `dir` at its default point, which is `point`. The reading of the start
/// then replays the cut journal. A start replays its `point` transactions and stops nothing.
/// An update then goes to the cut journal at the next sequence.
fn cut_starts_and_takes_updates(dir: &tempfile::TempDir, point: u64, case: &str) {
    let CutDecision::Cut(cut) = cut_at(dir, None, "cut-1", 5) else {
        panic!("{case}: a cut is decided");
    };
    assert_eq!(cut.at(), point, "{case}");
    assert!(reading_of(&stopped(dir)).is_ok(), "{case}: the cut replays");
    let (manager, _live, replayed) = restarted(dir);
    assert!(
        replayed.stopped.is_empty(),
        "{case}: {:?}",
        replayed.stopped
    );
    let count = usize::try_from(point).unwrap();
    assert_eq!(replayed.replayed, [(example_test(), count)], "{case}");
    manager
        .submit_update(command("u9", add("z", 9)), 600)
        .unwrap();
    let place = manager.control.places_of(&id("u9")).unwrap()[0];
    let (header, _) = Header::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    assert_eq!(
        (place.journal, place.sequence),
        (header.id.octets(), point + 1),
        "{case}"
    );
}

/// A crash stops a cut after each step of the order of a new journal. The next run of the
/// command finishes it, with or without a start between, and one audit row stays. The start
/// finishes nothing. It stops the zone after steps 1 to 3, and serves it after step 4. After
/// step 3 the file is missing, and the point 2 is past the floor 0, so the journal is lost. The
/// finished cut keeps frames 1 and 2, and an update then goes to it at sequence 3.
#[cfg(debug_assertions)]
#[test]
fn a_cut_stopped_after_each_step_is_finished_with_one_row() {
    for last in 1..=4 {
        for then in ["again", "start"] {
            let case = format!("after step {last}, {then}");
            let (dir, first) = three("damaged");
            assert!(matches!(
                cut_at(&dir, None, "cut-1", last),
                CutDecision::Cut(_)
            ));
            if then == "start" {
                let (_manager, _live, replayed) = restarted(&dir);
                assert_eq!(replayed.stopped.len(), usize::from(last < 4), "{case}");
            }
            let decided = cut_at(&dir, None, "cut-2", 5);
            if last == 1 {
                assert!(matches!(decided, CutDecision::Cut(_)), "{case}");
            } else {
                assert!(
                    matches!(decided, CutDecision::Finished { at: 2, .. }),
                    "{case}: {decided:?}"
                );
            }
            assert_eq!(cut_rows(&dir), 1, "{case}");
            let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            let replacement = zone::journal::Replacement::Cut {
                at: 2,
                from: zone::journal::JournalId::new(first),
            };
            assert_eq!(reading.header.replacement, Some(replacement), "{case}");
            assert_eq!(reading.transactions.len(), 2, "{case}");
            let cut = reading.header.id.octets();
            let row = stopped(&dir).control.journal(cut).unwrap();
            assert!(row.is_some_and(|row| !row.remake && row.in_place), "{case}");
            assert!(
                !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                "{case}"
            );
            let (manager, _live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "{case}: {:?}",
                replayed.stopped
            );
            manager
                .submit_update(command("u4", add("d", 4)), 600)
                .unwrap();
            let place = manager.control.places_of(&id("u4")).unwrap()[0];
            assert_eq!((place.journal, place.sequence), (cut, 3), "{case}");
        }
    }
}

/// A cut at the header base keeps no frame. Its header names the point 0 and the journal it
/// cuts, and one audit row records it. A start replays nothing and stops nothing, and an
/// update goes to the cut at sequence 1.
#[cfg(debug_assertions)]
#[test]
fn a_cut_at_the_header_base_keeps_no_frame() {
    let (dir, first) = three("damaged");
    assert!(matches!(
        cut_at(&dir, Some(0), "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let replacement = zone::journal::Replacement::Cut {
        at: 0,
        from: zone::journal::JournalId::new(first),
    };
    assert_eq!(reading.header.replacement, Some(replacement));
    assert!(reading.transactions.is_empty());
    assert_eq!(cut_rows(&dir), 1);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.replayed.is_empty(), "{:?}", replayed.replayed);
    manager
        .submit_update(command("u4", add("d", 4)), 600)
        .unwrap();
    let place = manager.control.places_of(&id("u4")).unwrap()[0];
    assert_eq!(
        (place.journal, place.sequence),
        (reading.header.id.octets(), 1)
    );
}

/// A cut journal starts and takes updates, for a damaged journal and for one that ends short.
#[test]
fn a_cut_journal_starts_and_takes_updates() {
    for case in ["damaged", "short"] {
        let (dir, _) = three(case);
        cut_starts_and_takes_updates(&dir, 2, case);
    }
}

/// A file that changed between the decision and the cut makes nothing. It writes no new
/// journal, no row of the ledger, no audit row and no `.new`. The cut is refused, and must be
/// decided again. The file goes missing or holds another journal. Or it keeps its header and
/// ends short of the point at 2, holds another frame 2, or holds another header base. A
/// directory in place of the file cannot be read, and answers as unreadable.
#[cfg(debug_assertions)]
#[test]
fn a_cut_of_a_file_that_changed_makes_nothing() {
    for case in [
        "missing",
        "another journal",
        "short of the point",
        "another frame",
        "another base",
        "a directory",
    ] {
        let (dir, _) = three("damaged");
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
            panic!("{case}: a cut is decided");
        };
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut header = reading.header.clone();
        match case {
            "another journal" => header.id = new_id(),
            "another base" => (header.base, header.base_checksum) = (1, [7; 32]),
            _ => {}
        }
        let zones = dir.path().join("state").join(crate::zones::DIR);
        if case == "a directory" {
            std::fs::create_dir(journal(&dir)).unwrap();
        } else if case != "missing" {
            let mut again = Journal::create(&zones, &header).unwrap();
            let frames = match case {
                "short of the point" | "another frame" => 1,
                _ => 0,
            };
            for (transaction, _) in &reading.transactions[..frames] {
                again.append(transaction).unwrap();
            }
            if case == "another frame" {
                let mut other = reading.transactions[1].0.clone();
                other.time += 1;
                again.append(&other).unwrap();
            }
        }
        let journals = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                .unwrap()
        };
        let before = journals(&manager);
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let command = state::JournalCommand {
            id: &id("cut-1"),
            origin: &origin,
            summary: "zone journal cut example-test",
            now: 500,
        };
        let error = manager.make_cut(cut, &command).expect_err("changed");
        if case == "a directory" {
            assert!(
                matches!(error, JournalCommandError::Unreadable(_)),
                "{case}: {error}"
            );
        } else {
            assert!(
                matches!(error, JournalCommandError::Refused(_)),
                "{case}: {error}"
            );
            let words = "changed since the cut was decided";
            assert!(error.to_string().contains(words), "{case}: {error}");
        }
        assert_eq!(journals(&manager), before, "{case}");
        assert_eq!(cut_rows(&dir), 0, "{case}");
        assert!(
            !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
            "{case}"
        );
    }
}

/// `recovered` runs the recovery of a start over the state root of `dir`, with no server.
fn recovered(dir: &tempfile::TempDir) -> crate::command::Recovered {
    stopped(dir).recover(190).unwrap()
}

/// A command waits across a crash of the cut between steps 3 and 4. The file is
/// missing, and the cut is not in place. Past the floor, the point of the cut makes the journal
/// lost, so the recovery keeps the command waiting. The cut again finishes, and the next
/// recovery decides it. At the floor, the cut keeps nothing past the files. So the recovery
/// decides the command at once, as the cut does.
#[test]
fn a_command_waits_across_a_cut_only_where_its_point_is_past_the_floor() {
    for (at, point) in [(None, 2), (Some(0), 0)] {
        let (dir, _) = three("damaged");
        let old = std::fs::read(journal(&dir)).unwrap();
        stopped(&dir)
            .control
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
            .unwrap();
        let CutDecision::Cut(cut) = cut_at(&dir, at, "cut-1", 3) else {
            panic!("at {point}: a cut is decided");
        };
        assert_eq!((cut.at(), cut.waiting()), (point, [id("u0")].as_slice()));
        // The crash after step 3 leaves the file missing, the cut in `.new` with its kept
        // frames, and the old file aside.
        let named = |name: &str| journal(&dir).with_file_name(format!("{FILE}.{name}"));
        assert!(!journal(&dir).exists(), "at {point}");
        let new = zone::journal::read(&std::fs::read(named("new")).unwrap()).unwrap();
        let kept = usize::try_from(point).unwrap();
        assert_eq!(new.transactions.len(), kept, "at {point}");
        assert_eq!(std::fs::read(named("replaced")).unwrap(), old, "at {point}");
        let state =
            |dir: &tempfile::TempDir| stopped(dir).control.get(&id("u0")).unwrap().unwrap().state;
        let first = recovered(&dir);
        let waits = first.waiting.contains(&id("u0"));
        assert_eq!(waits, point > 0, "at {point}: {first:?}");
        assert_eq!(first.discarded.contains(&id("u0")), !waits, "at {point}");
        if waits {
            assert_eq!(state(&dir), CommandState::Received, "at {point}");
        }
        let decided = cut_at(&dir, None, "cut-2", 5);
        assert!(
            matches!(decided, CutDecision::Finished { at, .. } if at == point),
            "at {point}: {decided:?}"
        );
        if waits {
            let next = recovered(&dir);
            assert!(next.discarded.contains(&id("u0")), "at {point}: {next:?}");
        }
        assert_eq!(state(&dir), CommandState::Failed, "at {point}");
    }
}

/// A cut survives a later generation. The generation moves the head mark to the cut journal.
/// The base mark stays the floor, a mark of the journal that the cut replaced. A restart then
/// stops nothing. It serves the kept records, without the record that the cut dropped.
#[test]
fn a_cut_survives_a_later_generation() {
    let (dir, first) = three("damaged");
    assert!(matches!(
        cut_at(&dir, None, "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let (manager, _live, _replayed) = restarted(&dir);
    generation(&manager, "after-the-cut", note_at("cut"), 700);
    let (held, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(held, cut, "the file still holds the cut");
    let marks = running_marks(&manager);
    assert_eq!(
        (marks.base.journal, marks.base.sequence, marks.base.checksum),
        (first, 0, [0; 32])
    );
    assert_eq!(
        (marks.head.journal, marks.head.sequence),
        (cut.id.octets(), 2)
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "b") && !serves(&live, "c"));
}

/// A cut survives a generation that marks past it. The test writes 100 transactions and
/// changes `server.toml`, so the head mark is at 100. It damages the 50th, and cuts at the
/// 49th, the default point. The start then serves the base with 49 transactions, and none
/// of the records of 50 to 100.
#[test]
fn a_cut_survives_a_generation_that_marks_past_it() {
    let (dir, manager, _live) = serving();
    for last in 1..=100u8 {
        let name = format!("u{last}");
        manager
            .submit_update(command(&name, add(&format!("h{last}"), last)), 200)
            .unwrap();
    }
    // The head mark that the generation must record: transaction 100, with its checksum.
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let head = crate::generation::JournalMark {
        journal: reading.header.id.octets(),
        sequence: 100,
        checksum: reading.transactions[99].1,
    };
    let toml = super::super::tests::replace("server.toml", "# a change\n");
    generation(&manager, "server", toml, 250);
    assert_eq!(running_marks(&manager).head, head);
    drop(manager);
    // The 50th frame starts after the header and 49 frames. Its last octet is the last octet
    // of the checksum.
    let mut written = Vec::new();
    reading.header.write(&mut written);
    for (transaction, _) in &reading.transactions[..50] {
        transaction.write(&mut written).unwrap();
    }
    bytes[written.len() - 1] ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.gone()), (49, 51));
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(example_test(), 49)]);
    assert!(serves(&live, "h1") && serves(&live, "h49"));
    assert!(!serves(&live, "h50") && !serves(&live, "h51") && !serves(&live, "h100"));
}

/// A crash stops a cut after each step, and a start then stops the zone with a reason.
/// The test reads it for a damaged journal and for one that ends short. After step
/// 1 it is the reason that the decision found. After step 2 it is the damage, or a file of a
/// journal that is not the current one. After step 3 the point past the floor makes the
/// journal lost. After step 4 the start stops nothing.
#[test]
fn a_start_after_each_step_of_a_cut_gives_its_reason() {
    for (case, last, words) in [
        ("damaged", 1, Some("damaged after transaction 2")),
        ("short", 1, Some("does not reach sequence 3")),
        ("damaged", 2, Some("damaged after transaction 2")),
        (
            "short",
            2,
            Some("which is not the current journal of the zone"),
        ),
        ("damaged", 3, Some("does not reach sequence 2")),
        ("short", 3, Some("does not reach sequence 2")),
        ("damaged", 4, None),
        ("short", 4, None),
    ] {
        let (dir, _) = three(case);
        assert!(matches!(
            cut_at(&dir, None, "cut-1", last),
            CutDecision::Cut(_)
        ));
        if last == 4 {
            // Step 5 did not run, so the ledger records the cut out of place.
            let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            let row = stopped(&dir).control.journal(cut.id.octets()).unwrap();
            assert!(row.is_some_and(|row| !row.in_place), "{case}");
        }
        let (_manager, _live, replayed) = restarted(&dir);
        let reasons: Vec<&str> = replayed
            .stopped
            .iter()
            .map(|(_, reason)| reason.as_str())
            .collect();
        let Some(words) = words else {
            assert!(reasons.is_empty(), "{case}, step {last}: {reasons:?}");
            continue;
        };
        assert_eq!(reasons.len(), 1, "{case}, step {last}: {reasons:?}");
        assert!(
            reasons[0].contains(words),
            "{case}, step {last}: {reasons:?}"
        );
    }
}

/// While the server runs, `bound` refuses a file that holds another journal of the zone, a
/// file whose header base is not the floor that the ledger records, and a journal that changed
/// the transaction that a counting mark names.
#[test]
fn bound_refuses_a_file_that_differs_from_its_chain() {
    let replace = |dir: &tempfile::TempDir, header: &Header| {
        std::fs::remove_file(journal(dir)).unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, header).unwrap());
    };
    // Another journal of the zone in place of the remake.
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, _) = restarted(&dir);
    let stranger = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    replace(&dir, &stranger);
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another journal");
    assert!(error.to_string().contains("is lost"), "{error}");
    drop(manager);

    // The remake with another checksum at its floor.
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, _) = restarted(&dir);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, _) = Header::read(&bytes).unwrap();
    header.base_checksum = [1; 32];
    replace(&dir, &header);
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another floor");
    assert!(error.to_string().contains("does not hold"), "{error}");
    drop(manager);

    // A marked journal whose transaction at the head mark changed.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut reading = zone::journal::read(&bytes).unwrap();
    let header = reading.header.clone();
    let (mut changed, _) = reading.transactions.remove(0);
    changed.time += 1;
    replace(&dir, &header);
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut rewritten, _) = Journal::open(&zones, &example_test()).unwrap();
    rewritten.append(&changed).unwrap();
    drop(rewritten);
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("a changed mark");
    assert!(error.to_string().contains("is lost"), "{error}");
}

/// A journal whose file is there and that the ledger does not record in place is recorded in
/// place before the append. A row out of place with no file leaves no entry in the health
/// report, and the next update makes a first journal.
#[test]
fn a_journal_not_in_place_is_recorded_before_its_append() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    let row = manager
        .control
        .journal(header.id.octets())
        .unwrap()
        .unwrap();
    assert!(row.in_place, "recorded in place before the append");
    assert!(serves(&live, "a"));
    drop(manager);

    // The same row out of place, with no file.
    let (dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    assert_ne!(first, header.id.octets(), "a first journal of its own");
}

/// An update that `bound` refuses records nothing in place: a remake not in place, served by
/// the start, whose file then holds another checksum at its floor, is refused, and its row
/// stays out of place.
#[test]
fn a_refused_update_records_nothing_in_place() {
    let (dir, remake, ledger) = remade(false, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, _) = Header::read(&bytes).unwrap();
    header.base_checksum = [1; 32];
    std::fs::remove_file(journal(&dir)).unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another floor");
    assert!(error.to_string().contains("does not hold"), "{error}");
    assert!(!ledger.journal(remake).unwrap().unwrap().in_place);
}

/// A missing journal that the revision marks and that is not lost: an empty journal, marked at
/// its base, whose file then goes. The start serves the files, and the next update makes the
/// journal again as a remake of it before its row, and takes the path of today.
#[test]
fn a_missing_marked_journal_that_is_not_lost_is_remade() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    generation(&manager, "note", note(), 250);
    let marked = manager.recorded_generation(2).unwrap().unwrap();
    assert_eq!(marked.journals.len(), 1, "the empty journal is marked");
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("makes it again"));
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    assert!(serves(&live, "a"));
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::zones::DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake {
            from: Some(header.id)
        })
    );
    let remake = reading.header.id.octets();
    assert!(manager.control.journal(remake).unwrap().unwrap().in_place);
    assert_eq!(
        manager.control.replacement(remake).unwrap(),
        Some(state::Replacement::Remake {
            from: Some(header.id.octets())
        })
    );
    assert_eq!(
        manager.control.places_of(&id("u1")).unwrap()[0].journal,
        remake
    );
}

/// A journal that the marks name and that is missing is lost, and its zone is stopped. A
/// journal made under one revision and missing when the next was made is lost at that
/// generation, which keeps its anchor, so the start replays it when it comes back.
#[test]
fn a_lost_journal_stops_and_one_lost_at_a_generation_comes_back() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    // The missing journal does not reach the head mark, so it is lost.
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    // Made under revision 1, aside when revision 2 was made, back for the start. The journal
    // was lost at revision 2, because the ledger knew sequence 1 of it, so revision 2 kept the
    // anchor as base and head, and the start replays the journal that came back.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let path = journal(&dir);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(&manager, "note", note(), 250);
    let marks = running_marks(&manager);
    assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
    std::fs::rename(&aside, &path).unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(serves(&live, "a"));
}

/// A header cut short in a zone that no revision marks or lists is a create that did not
/// finish: the start moves it aside under a name that no earlier file holds, so the octets of
/// every torn create stay, and the next update makes the journal again.
#[test]
fn the_start_moves_a_header_cut_short_aside() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let path = journal(&dir);
    let directory = path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("updates.jnl.torn"), b"earlier").unwrap();
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(!path.exists());
    assert_eq!(
        std::fs::read(directory.join("updates.jnl.torn")).unwrap(),
        b"earlier"
    );
    assert_eq!(
        std::fs::read(directory.join("updates.jnl.torn.2")).unwrap(),
        b"TADORUJ1"
    );
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    assert!(path.exists());
}

/// The update `rest` at `owner` in the zone `apex`, both in wire form, `owner` relative.
fn update_in(apex: &[u8], rest: &[u8], owner: &[u8]) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(rest);
    Update::parse(&bytes).unwrap().into_owned()
}

const OTHER: &[u8] = b"\x05other\x04test\x00";

fn command_other(name: &str, update: Update<'static>) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        },
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: other_test(),
            update,
            sender: sender(),
            transport: Transport::Tcp,
        },
    }
}

/// A second zone, `other.test`, whose `mail` is an alias of `ns`.
fn add_other(manager: &ConfigManager) {
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        manager,
        "add-other",
        Payload::Batch(vec![
            files("zone.toml", &meta("other.test")),
            files(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n",
            ),
        ]),
        120,
    );
}

fn other_test() -> zone::ZoneId {
    zone::ZoneId::new("other-test").unwrap()
}

/// Two zones replayed together: `example.test` adds an MX at `mail.other.test`, which an
/// update of `other.test` made an address first. Checked one zone at a time in the order of
/// the set, the MX names an alias; checked together, both replay and both take updates.
#[test]
fn two_zones_replay_together() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete_alias), 200)
        .unwrap();
    let address = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
        b"\x04mail",
    );
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    manager
        .submit_update(command("e1", update(&mx, b"\x02mx")), 202)
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed.len(), 2, "{:?}", replayed.replayed);
    manager
        .submit_update(command("e2", add("a", 1)), 300)
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o3", more), 301)
        .unwrap();
}

/// The rules of a set run on the set that a generation and the start serve, with the journals
/// replayed. The files of `other.test` hold `mail` as an alias, and its journal turns it into
/// an address. A generation that adds an MX of `example.test` at `mail.other.test` passes, and
/// the next start serves it. The control: without the journal, the same generation is refused.
#[test]
fn a_rule_that_the_files_break_and_a_journal_mends_refuses_nothing() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for mended in [true, false] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        if mended {
            let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
            manager
                .submit_update(command_other("o1", delete), 200)
                .unwrap();
            let address = update_in(OTHER, &address_record(25), b"\x04mail");
            manager
                .submit_update(command_other("o2", address), 201)
                .unwrap();
        }
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        let outcome = manager.submit(super::super::tests::command("mx", edit), 300);
        if !mended {
            let error = outcome.expect_err("the MX names an alias");
            assert!(error.to_string().contains("is an alias"), "{error}");
            continue;
        }
        outcome.unwrap();
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "mx"));
    }
}

/// The state of the test above where the journal mends the rule, with the last frame of the
/// journal of `other.test` then damaged. The start stops `other.test`, and the MX of
/// `example.test` at `mail.other.test` stays in the files.
fn mended_then_damaged() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete), 200)
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    damage_other(&dir);
    dir
}

/// Where no zone replays, the start checks the set at its files with each zone that it
/// stops by its name. `other.test` is stopped for its damaged journal, so the MX at
/// `mail.other.test` breaks no rule, and the start serves it.
#[test]
fn the_start_checks_the_set_at_its_files_with_its_stops() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    let (_manager, live, replayed) = restarted(&dir);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    assert!(serves(&live, "mx"));
}

/// A remake is refused where it would put a zone back at files that break a rule, which its
/// journal mends. The remake of `other.test` would serve `mail` as an alias again, which the
/// MX of `example.test` names, so the next start would refuse the set. The check of the set
/// after the remake names the rule.
#[test]
fn a_remake_is_refused_where_the_files_break_a_rule_that_its_journal_mends() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    drop(restarted(&dir));
    refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
}

/// The refusal of a journal command is `Refused`, and names `rule`.
fn refused_with<T: std::fmt::Debug>(outcome: Result<T, JournalCommandError>, rule: &str) {
    match outcome {
        Err(JournalCommandError::Refused(reason)) => {
            assert!(reason.contains(rule), "{reason}");
        }
        other => panic!("a refusal that names {rule}: {other:?}"),
    }
}

/// The journal of `other.test` takes two updates, and its last frame is then damaged, so the
/// start stops the zone.
fn other_stopped(dir: &tempfile::TempDir, manager: ConfigManager) {
    for (name, last) in [("m1", 26), ("m2", 27)] {
        let more = update_in(OTHER, &address_record(last), b"\x04more");
        manager
            .submit_update(command_other(name, more), 200)
            .unwrap();
    }
    drop(manager);
    damage_other(dir);
}

/// A zone stopped when an MX came that its files break. `other.test` is stopped, and a
/// generation adds the MX of `example.test` at `mail.other.test`, which counts the stopped
/// zone by its name. A remake of `other.test` would serve `mail` as an alias again.
#[test]
fn a_remake_of_a_zone_stopped_when_the_mx_came_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    other_stopped(&dir, manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
}

/// `example.test` holds the MX at `mail.other.test`, and the journal of `other.test` turns
/// `mail` into an address. Then the journal of `example.test` is damaged, and with `stopped`
/// the journal of `other.test` too.
fn mx_mended_by_other(stopped: bool) -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete), 200)
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    for (name, last) in [("u1", 1), ("u2", 2)] {
        manager
            .submit_update(command(name, add("a", last)), 310)
            .unwrap();
    }
    drop(manager);
    let mut damaged = std::fs::read(journal(&dir)).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(journal(&dir), &damaged).unwrap();
    if stopped {
        damage_other(&dir);
    }
    dir
}

/// A remake of a zone whose own record breaks a rule that another zone's journal mends
/// passes, and the next start serves the MX. Where the journal of `other.test` is damaged too,
/// the remake passes as well, because `other.test` counts by its name, and the next start keeps
/// it stopped.
#[test]
fn a_remake_passes_where_another_zones_journal_mends_its_rule() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for other_stopped in [false, true] {
        let dir = mx_mended_by_other(other_stopped);
        drop(restarted(&dir));
        let decided = remake_lost(&dir, "remake-1", 5);
        assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
        let (_manager, live, replayed) = restarted(&dir);
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        let expected = if other_stopped {
            vec![other_test()]
        } else {
            Vec::new()
        };
        assert_eq!(stopped, expected, "{other_stopped}");
        assert!(serves(&live, "mx"), "{other_stopped}");
    }
}

/// Another zone whose journal cannot be read refuses the remake as unreadable, and names that
/// zone. The directory of `other.test` can be passed through and not read.
#[cfg(unix)]
#[test]
fn a_remake_beside_a_journal_that_cannot_be_read_is_unreadable() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    use std::os::unix::fs::PermissionsExt;
    let dir = mx_mended_by_other(false);
    drop(restarted(&dir));
    let directory = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("other-test");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&directory, mode(0o311)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::File::open(&directory).is_ok() {
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        return;
    }
    let decided = stopped(&dir).decide_remake(&example_test());
    std::fs::set_permissions(&directory, mode(0o755)).unwrap();
    match decided {
        Err(JournalCommandError::Unreadable(reason)) => {
            assert!(reason.contains("other-test"), "{reason}");
        }
        other => panic!("an unreadable journal of another zone: {other:?}"),
    }
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    assert!(!new.exists(), "no remake started");
}

/// A remake is refused where a `[[forward]]` needs a cut that only the journal of the zone
/// holds. An update of `other.test` delegates `iot`, and a generation forwards
/// `iot.other.test`. Once the journal is damaged, the start stops the zone and serves the rest.
/// A remake would serve the files of `other.test`, which hold no cut at `iot`.
#[test]
fn a_remake_is_refused_where_a_forward_needs_a_cut_of_its_journal() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut delegation = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    delegation.extend_from_slice(b"\x02ns\x07example\x03net\x00");
    manager
        .submit_update(
            command_other("o1", update_in(OTHER, &delegation, b"\x03iot")),
            200,
        )
        .unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    generation(
        &manager,
        "forward",
        super::super::tests::replace("server.toml", forward),
        250,
    );
    other_stopped(&dir, manager);
    let (_manager, _live, replayed) = restarted(&dir);
    let stopped_zones: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped_zones, [other_test()]);
    drop(_manager);
    refused_with(
        stopped(&dir).decide_remake(&other_test()),
        "across the files",
    );
}

/// A remake is refused where another zone's journal breaks a rule with the files of the zone.
/// `other.test` is stopped, and an update of `example.test` adds an MX at
/// `mail.other.test`, which the files of `other.test` hold as an alias. The next start would
/// stop `example.test` for that replay, so the remake of `other.test` is refused.
#[test]
fn a_remake_is_refused_where_another_zones_journal_breaks_the_rule() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    other_stopped(&dir, manager);
    let (manager, _live, _replayed) = restarted(&dir);
    let outcome = manager.submit_update(command("e1", mx_at_other_mail()), 300);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    drop(manager);
    refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
}

/// A cut is checked at its point. The journal of `other.test` deletes the alias `mail`, adds it
/// again, and deletes it again. An MX of `example.test` then names `mail.other.test`, and a
/// fourth frame is damaged. A cut at 2 keeps the alias and drops the frame that mends it, so
/// it is refused. A cut at 3 passes, and the next start replays its three frames and serves
/// the MX.
#[test]
fn a_cut_that_keeps_a_breaking_frame_and_drops_its_mend_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = update_in(OTHER, &alias, b"\x04mail");
    for (name, change) in [("o1", delete.clone()), ("o2", alias), ("o3", delete)] {
        manager
            .submit_update(command_other(name, change), 200)
            .unwrap();
    }
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 250);
    let more = update_in(OTHER, &address_record(26), b"\x04more");
    manager
        .submit_update(command_other("o4", more), 260)
        .unwrap();
    drop(manager);
    damage_other(&dir);
    drop(restarted(&dir));
    refused_with(
        stopped(&dir).decide_cut(&other_test(), Some(2)),
        "is an alias",
    );
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), Some(3)).unwrap() else {
        panic!("a cut at 3 to make");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        summary: "zone journal cut other-test",
        now: 500,
    };
    manager.make_cut(cut, &journal_command).unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(other_test(), 3)]);
    assert!(serves(&live, "mx"));
}

/// The remake of a zone with no anchor runs the check too. A rollback lists `other.test`, and
/// its journal is then damaged, so the start stops it. A generation adds the MX of
/// `example.test` at `mail.other.test`, which the files of `other.test` hold as an alias. The
/// remake of `other.test` would serve those files, so it is refused.
#[test]
fn a_remake_of_a_zone_with_no_anchor_is_checked_too() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let listed_from = manager.generations.current().unwrap().unwrap();
    for (name, last) in [("m1", 26), ("m2", 27)] {
        let more = update_in(OTHER, &address_record(last), b"\x04more");
        manager
            .submit_update(command_other(name, more), 200)
            .unwrap();
    }
    generation(&manager, "note", note(), 210);
    generation(&manager, "back", Payload::Rollback { to: listed_from }, 220);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["other-test"]);
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
}

/// A retry of a cut that a crash stopped after step 2 finishes first, though the files break
/// a rule that the journal mends. The check of the set after a command runs only for new work.
#[test]
fn a_retry_of_an_interrupted_cut_finishes_where_the_files_break_a_rule() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    drop(restarted(&dir));
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), None).unwrap() else {
        panic!("a cut to decide");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        summary: "zone journal cut other-test",
        now: 500,
    };
    manager.make_cut_through(&cut, &journal_command, 2).unwrap();
    drop(manager);
    let decided = stopped(&dir).decide_cut(&other_test(), None).unwrap();
    assert!(
        matches!(decided, CutDecision::Finished { .. }),
        "{decided:?}"
    );
}

/// The control of the checks after a journal command: a remake whose result breaks nothing
/// passes.
#[test]
fn a_remake_that_breaks_nothing_passes() {
    let dir = damaged_journal();
    drop(restarted(&dir));
    let decided = stopped(&dir).decide_remake(&example_test()).unwrap();
    assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
}

/// The A record 192.0.2.`last`, from its type on.
fn address_record(last: u8) -> [u8; 14] {
    [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
}

/// An update of a stopped zone that reaches `Zone::update` fails as `Failed`, with SERVFAIL.
/// Its problem row reads back the same.
#[test]
fn an_update_of_a_stopped_zone_fails() {
    let (_dir, _manager, live) = serving();
    let held = live.load();
    let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
    let stopped = zone
        .expect("the zone")
        .clone()
        .with_stopped(Arc::from("damaged"));
    let now = std::time::SystemTime::now();
    let error = stopped.update(&add("a", 1), zone::SerialScheme::default(), now);
    let failed = UpdateFailed::from_update(error.expect_err("a stopped zone"));
    assert!(matches!(failed, UpdateFailed::Failed { .. }), "{failed}");
    assert_eq!(failed.rcode(), Rcode::SERVFAIL);
    let read = UpdateFailed::from_problem(&failed.problem()).expect("a problem that reads");
    assert!(matches!(read, UpdateFailed::Failed { .. }), "{read}");
    assert_eq!(read.to_string(), failed.to_string());
}

/// A replay onto a stopped zone is a defect of this build, and no stop for the journal. Any
/// other transaction that does not replay stops the zone for its journal, or fails where the
/// chain of the zone could not be read.
#[test]
fn a_replay_onto_a_stopped_zone_is_no_stop_for_the_journal() {
    let stopped = zone::ReplayError::Stopped {
        apex: dns_proto::Name::from_text("example.test").unwrap(),
        reason: "damaged".into(),
    };
    assert!(matches!(Stop::of_replay(&stopped, false), Stop::Failed(_)));
    let other = zone::ReplayError::TimedSoa { sequence: 1 };
    assert!(matches!(Stop::of_replay(&other, false), Stop::Journal(_)));
    assert!(matches!(Stop::of_replay(&other, true), Stop::Failed(_)));
}

/// Flip an octet in the last transaction of the journal of `other.test`, so the start stops it.
fn damage_other(dir: &tempfile::TempDir) {
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let path = zones.join("other-test").join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
}

/// Hold that the start stopped `other.test` alone and kept the replay of `example.test`.
fn other_alone_stopped(replayed: &Replayed) {
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    let kept = replayed
        .replayed
        .iter()
        .any(|(id, _)| *id == example_test());
    assert!(kept, "{:?}", replayed.replayed);
}

/// The MX of `example.test` at `mail.other.test`, which the files of `other.test` hold as an
/// alias.
fn mx_at_other_mail() -> Update<'static> {
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    update(&mx, b"\x02mx")
}

/// The check of an update, the check of a generation and the start read a stopped zone by its
/// name alone. The rules of a set do so too. With `other.test` stopped, an update of
/// `example.test` names `mail.other.test`, which its files hold as an alias. The update passes,
/// a generation after it is not refused, and the next start keeps the replay. Review found the
/// generation and the start reading the files of the stopped zone, so the start stopped
/// `example.test`.
#[test]
fn a_host_of_a_stopped_zone_holds_through_a_generation_and_a_start() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, last) in [("o1", 26), ("o2", 27)] {
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        let more = update_in(OTHER, &address, b"\x04more");
        manager
            .submit_update(command_other(name, more), 200)
            .unwrap();
    }
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let outcome = manager.submit_update(command("e1", mx_at_other_mail()), 300);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    generation(&manager, "note", note(), 400);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
}

/// A damaged zone whose files break a rule with the replay of another zone refuses nothing.
/// An update of `other.test` turns `mail` from an alias into an address, and an MX of
/// `example.test` names it. Then the journal of `other.test` is damaged. The start stops
/// `other.test`, keeps the replay of `example.test`, and a generation is not refused.
#[test]
fn a_damaged_zone_whose_files_break_a_rule_with_a_replay_refuses_nothing() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete_alias), 200)
        .unwrap();
    let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
    let address = update_in(OTHER, &address, b"\x04mail");
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    manager
        .submit_update(command("e1", mx_at_other_mail()), 202)
        .unwrap();
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
    generation(&manager, "note", note(), 400);
}

/// The check of an update reads a zone held stopped whose journal replays with its replay, as
/// the check of a generation reads it. The journal of `other.test` adds the alias `alias`, and
/// its last frame is damaged, so the start stops the zone. A cut keeps the frames before the
/// damage, and the zone stays stopped in this process. An MX of `example.test` at
/// `alias.other.test` is then refused, and a generation after it is not. An update that names
/// no host of the zone passes.
#[test]
fn an_update_reads_a_zone_held_stopped_with_its_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let address = |last| vec![0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    for (name, rest, owner) in [
        ("o1", alias, &b"\x05alias"[..]),
        ("o2", address(26), b"\x04more"),
        ("o3", address(27), b"\x04more"),
    ] {
        let change = update_in(OTHER, &rest, owner);
        manager
            .submit_update(command_other(name, change), 200)
            .unwrap();
    }
    drop(manager);
    damage_other(&dir);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), Some(2)).unwrap() else {
        panic!("a cut is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        summary: "zone journal cut other-test",
        now: 300,
    };
    manager.make_cut(cut, &journal_command).unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
    mx.extend_from_slice(b"\x05alias");
    mx.extend_from_slice(OTHER);
    let outcome = manager.submit_update(command("e1", update(&mx, b"\x02mx")), 400);
    let error = outcome.expect_err("an MX at an alias of the replay");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    generation(&manager, "note", note(), 500);
    let outcome = manager.submit_update(command("e2", add("a", 1)), 600);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let snapshot = live.load();
    let other = snapshot
        .zones
        .iter()
        .find(|zone| *zone.id() == other_test());
    assert!(other.is_some_and(|zone| zone.stopped().is_some()));
}

/// A manager that serves `example.test` and `other.test`, where an update of `other.test`
/// made `alias.other.test` an alias and its publish panicked. The journal holds the alias,
/// the zone served lacks it, and the head of `other.test` is `Unsettled`.
pub(in crate::command) fn unsettled_alias() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let (armed, hook) = armed_hook();
    let manager = manager.with_live(Arc::clone(&live)).with_zones_commit(hook);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    let batch = vec![
        files("zone.toml", ZONE_META),
        files("records.zone", ZONE_RECORDS),
    ];
    generation(&manager, "add-zone", Payload::Batch(batch), 100);
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
    unsettle(&manager, &armed, alias);
    assert!(!holds_new_named(&live, "alias.other.test"));
    (dir, manager, live)
}

use std::sync::atomic::AtomicBool;

/// A zones hook that panics once each time `armed` is set.
fn armed_hook() -> (Arc<AtomicBool>, Box<dyn crate::command::ZonesCommitted>) {
    use std::sync::atomic::Ordering;
    let armed = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&armed);
    let hook = Box::new(move |_: &Arc<zone::Zones>| {
        if set.swap(false, Ordering::SeqCst) {
            panic!("a zones hook that fails once");
        }
    });
    (armed, hook)
}

/// Submit `command` with the hook armed, so its publish panics and its zone is `Unsettled`.
fn unsettle(manager: &ConfigManager, armed: &AtomicBool, command: Command) {
    use std::sync::atomic::Ordering;
    let Payload::ZoneUpdate { zone, .. } = command.payload.clone() else {
        panic!("an update");
    };
    armed.store(true, Ordering::SeqCst);
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command, 200)
    }));
    assert!(first.is_err(), "the hook panicked");
    assert!(matches!(manager.head(&zone), Some(Head::Unsettled { .. })));
}

/// The MX of `example.test` at `target.other.test`.
fn mx_at_other(target: &[u8]) -> Update<'static> {
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0];
    mx.push(u8::try_from(2 + target.len() + OTHER.len()).unwrap());
    mx.extend_from_slice(&[0, 10]);
    mx.extend_from_slice(target);
    mx.extend_from_slice(OTHER);
    update(&mx, b"\x02mx")
}

/// The check of an update reads a zone whose head is `Unsettled` with its replay. The journal
/// of `other.test` holds the alias `alias`, which the zone served lacks. An MX of
/// `example.test` at `alias.other.test` is refused. An MX at the address `ns.other.test`
/// passes, and `other.test` serves the copy it served. A generation after both is not refused.
#[test]
fn an_update_reads_an_unsettled_zone_with_its_replay() {
    let (_dir, manager, live) = unsettled_alias();
    let outcome = manager.submit_update(command("e1", mx_at_other(b"\x05alias")), 300);
    let error = outcome.expect_err("an MX at an alias of the replay");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    let outcome = manager.submit_update(command("e2", mx_at_other(b"\x02ns")), 400);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(holds_new_named(&live, "mx.example.test"));
    assert!(!holds_new_named(&live, "alias.other.test"));
    generation(&manager, "note", note(), 500);
}

/// The set that an update publishes shares each held zone with the set served before it,
/// rather than a copy. `other.test` is `Unsettled`, and an update of `example.test` applies.
/// The zone `other.test` that the new set holds is the one the set before held, at the same
/// address, and `example.test` is a new zone.
#[test]
fn an_update_publishes_a_held_zone_by_its_arc() {
    let (_dir, manager, live) = unsettled_alias();
    let before = live.snapshot();
    let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let after = live.snapshot();
    let zone = |snapshot: &crate::live::Snapshot, id: zone::ZoneId| {
        let held = snapshot.zones.iter().find(|zone| *zone.id() == id);
        std::ptr::from_ref(held.expect("the zone is held"))
    };
    assert_eq!(zone(&after, other_test()), zone(&before, other_test()));
    assert_ne!(zone(&after, example_test()), zone(&before, example_test()));
}

/// A held zone whose journal cannot be read fails the update with SERVFAIL, before its row.
/// The same identifier then applies once the journal reads again. An update of a zone that
/// this server does not hold reads nothing, and gets NOTAUTH. One that the policy refuses reads
/// nothing either, and gets REFUSED.
#[cfg(unix)]
#[test]
fn a_held_journal_that_cannot_be_read_fails_the_update_before_its_row() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, manager, _live) = unsettled_alias();
    let directory = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("other-test");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&directory, mode(0o311)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::File::open(&directory).is_ok() {
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        return;
    }
    let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
    let nowhere = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("nowhere-test").unwrap(),
            update: add("a", 1),
            sender: sender(),
            transport: Transport::Tcp,
        },
        ..command("n1", add("a", 1))
    };
    let nowhere = manager.submit_update(nowhere, 300);
    let refused = sent_by(command("s1", add("a", 1)), stranger(), Transport::Tcp);
    let refused = manager.submit_update(refused, 300);
    std::fs::set_permissions(&directory, mode(0o755)).unwrap();
    let error = nowhere.expect_err("a zone that this server does not hold");
    assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
    let error = refused.expect_err("a sender that no rule names");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    let error = outcome.expect_err("nothing says whether the journal replays");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(error.rcode(), Rcode::SERVFAIL);
    assert!(error.to_string().contains("other-test"), "{error}");
    assert!(manager.control.get(&id("e1")).unwrap().is_none());
    let outcome = manager.submit_update(command("e1", add("a", 1)), 400);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// An `Unsettled` zone that the reading stops for its journal counts by its name, as the check
/// of a generation reads it. The journal of `other.test` makes `alias` an alias. The files of
/// `example.test` then name it in an MX, so the start stops `other.test`. `example.test` takes
/// an update whose publish panics, and its journal is damaged. An MX of `third.test` at
/// `alias.other.test` is refused, and a generation after it is not.
#[test]
fn an_unsettled_zone_stopped_for_its_journal_counts_by_its_name() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
    manager.submit_update(alias, 200).unwrap();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/third-test/{name}")),
        content: content.into(),
    };
    let records = format!("{ZONE_RECORDS}mx IN MX 10 alias.other.test.\n");
    let third_records = "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (1 3600 600 \
                         604800 300)\n@ IN NS ns.third.test.\nns IN A 192.0.2.3\n";
    let batch = vec![
        super::super::tests::replace("zones/example-test/records.zone", &records),
        files("zone.toml", &meta("third.test")),
        files("records.zone", third_records),
    ];
    generation_of_files(&manager, "edit", Payload::Batch(batch), 300);
    drop(manager);
    let live = Arc::new(Live::starting());
    let (armed, hook) = armed_hook();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_zones_commit(hook);
    manager.recover(190).unwrap();
    let replayed = replay_start(&manager, &live);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    unsettle(&manager, &armed, command("e1", add("a", 1)));
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
    mx.extend_from_slice(b"\x05alias");
    mx.extend_from_slice(OTHER);
    let third = Command {
        origin: ChangeOrigin::DynamicUpdate {
            zone: "third-test".into(),
        },
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("third-test").unwrap(),
            update: update_in(b"\x05third\x04test\x00", &mx, b"\x02mx"),
            sender: sender(),
            transport: Transport::Tcp,
        },
        ..command("t1", add("a", 1))
    };
    let error = manager
        .submit_update(third, 400)
        .expect_err("an MX at an alias");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    generation(&manager, "note", note(), 500);
}

/// Set up `other.test` held, change the running generation with `damage`, and send an update
/// of `example.test`. It must fail with SERVFAIL and a reason that `says` names, before its
/// row, with nothing in the journal of `example.test` and the set served the same one.
fn refused_for_a_held_zone(
    name: &str,
    says: &str,
    damage: impl FnOnce(&tempfile::TempDir, &std::path::Path),
) {
    let (dir, manager, live) = unsettled_alias();
    let revision = manager.generations.current().unwrap().unwrap();
    damage(&dir, &manager.generations.directory(revision));
    // The journal of `example.test`, by its length, which no update has made yet.
    let journal_file = dir.path().join("state/zones/example-test/updates.jnl");
    let journal = || std::fs::metadata(&journal_file).map(|file| file.len()).ok();
    let before = journal();
    // A publication of zones keeps the revision, so the set served is compared by identity.
    let served = live.snapshot();

    let error = manager
        .submit_update(command(name, add("a", 1)), 300)
        .expect_err("a held zone that is not as recorded");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{name}: {error}");
    assert!(error.to_string().contains(says), "{name}: {error}");
    assert!(
        manager.control.get(&id(name)).unwrap().is_none(),
        "{name}: the update has a row"
    );
    assert_eq!(journal(), before, "{name}: the journal grew");
    assert!(
        Arc::ptr_eq(&live.snapshot(), &served),
        "{name}: another set was published"
    );
}

/// Make a file of a generation writable, as damage finds it.
fn writable(path: &std::path::Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// A held zone is built from its files as they were recorded. A file of it that is not, by a
/// comment line more, fails the update with SERVFAIL before its row, and so does a file in its
/// directory that the manifest does not name. The whole running set was read with no check of
/// either, so both built the zone and the update applied.
#[test]
fn a_held_zone_that_is_not_as_recorded_fails_the_update_before_its_row() {
    refused_for_a_held_zone(
        "changed",
        "does not match what was recorded for it",
        |_, running| {
            let file = running.join("zones/other-test/records.zone");
            writable(&file);
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("; changed on the disk\n");
            std::fs::write(&file, text).unwrap();
        },
    );
    refused_for_a_held_zone(
        "unrecorded",
        "is in the generation and not in what was recorded for it",
        |_, running| {
            let extra = running.join("zones/other-test/extra.zone");
            std::fs::write(extra, "; not recorded\n").unwrap();
        },
    );
}

/// A link in place of the directory of a held zone, or of `zones` itself, fails the update
/// with SERVFAIL before its row. Each link leads to a copy of what it replaced, outside the
/// generation, so every file read through it matches its record. The walk of the whole set
/// refused a link, and the first read of the files of one held zone (`zone_files_in`)
/// followed it. Review found it.
#[cfg(unix)]
#[test]
fn a_held_zone_behind_a_link_fails_the_update_before_its_row() {
    /// Copy the tree at `from` to `to`, and put a link to the copy where `from` was.
    fn linked(from: &std::path::Path, to: &std::path::Path) {
        fn copy(from: &std::path::Path, to: &std::path::Path) {
            std::fs::create_dir(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    copy(&entry.path(), &to.join(entry.file_name()));
                } else {
                    std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
                }
            }
        }
        copy(from, to);
        std::fs::remove_dir_all(from).unwrap();
        std::os::unix::fs::symlink(to, from).unwrap();
    }
    refused_for_a_held_zone("zone", "is a symbolic link", |dir, running| {
        linked(
            &running.join("zones/other-test"),
            &dir.path().join("copy-of-other-test"),
        );
    });
    refused_for_a_held_zone("zones", "is a symbolic link", |dir, running| {
        linked(&running.join("zones"), &dir.path().join("copy-of-zones"));
    });
}

/// The update path holds the files of the zones it holds, not the running set. The child
/// makes the zone `other.test` held, as `unsettled_alias` does, under a revision with 32 MiB of
/// notes, and the peak is measured over the update of `example.test` alone. The control holds
/// the running set once, after the same setup. Measured on Linux: nothing past what the
/// process held now, 32 MiB with the whole running set read, and the control reaches the set,
/// less what the measure misses (`peak::MISSED`).
#[cfg(target_os = "linux")]
#[test]
fn an_update_holds_the_files_of_its_held_zones_alone() {
    use crate::peak::{MISSED, can_measure, child_step, in_a_child, peak_of, report};
    const TEST: &str = "command::updates::tests::an_update_holds_the_files_of_its_held_zones_alone";
    const FILE_BYTES: usize = 4 * 1024 * 1024;
    const FILES: usize = 8;
    const SET_BYTES: u64 = (FILE_BYTES * FILES) as u64;

    if let Some((step, _)) = child_step() {
        let (_dir, manager, _live) = unsettled_alias();
        let notes = (0..FILES)
            .map(|at| Payload::CreateFile {
                path: std::path::PathBuf::from(format!("notes/fill-{at}.md")),
                content: "#".repeat(FILE_BYTES),
            })
            .collect();
        generation(&manager, "notes", Payload::Batch(notes), 250);
        // Still held, or the step would measure an update that reads no zone.
        assert!(matches!(
            manager.head(&other_test()),
            Some(Head::Unsettled { .. })
        ));
        let revision = manager.generations.current().unwrap().unwrap();
        let running = manager.generations.directory(revision);
        match step.as_str() {
            "one set" => report(peak_of(|| {
                let held = crate::command::read_set(&running).unwrap();
                assert!(held.len() >= FILES);
            })),
            "update" => report(peak_of(|| {
                let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
                assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            })),
            other => panic!("no step {other}"),
        }
        return;
    }
    if !can_measure() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let Some(control) = in_a_child(TEST, "one set", dir.path()) else {
        return;
    };
    assert!(
        control + MISSED >= SET_BYTES,
        "holding one set of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see a held set"
    );
    let Some(peak) = in_a_child(TEST, "update", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES / 2,
        "the update held {peak} bytes at once, for a running set of {SET_BYTES}"
    );
}

/// A refusal that the replay of a held zone gives without the update is none of the
/// update's. The journal of `other.test` deletes its cut `iot`, and a forward under
/// `iot.other.test` then breaks the set with the replay, so a generation is refused. The start
/// holds the zone stopped, and an update of `example.test` applies.
#[test]
fn an_update_passes_where_a_held_replay_alone_breaks_the_set() {
    let (dir, manager, _live) = serving();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                   300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n\
                   iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
    let zone_toml = &meta("other.test");
    let batch = vec![
        files("zone.toml", zone_toml),
        files("records.zone", records),
    ];
    generation(&manager, "add-other", Payload::Batch(batch), 120);
    let delete_cut = update_in(OTHER, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .submit_update(command_other("o1", delete_cut), 200)
        .unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    let forward = super::super::tests::replace("server.toml", forward);
    generation_of_files(&manager, "forward", forward, 300);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    manager
        .submit(super::super::tests::command("note", note()), 400)
        .expect_err("the replay of other.test breaks the forward");
    let outcome = manager.submit_update(command("e1", add("a", 1)), 500);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// A replay that the passes of the start do not keep counts as stopped for the rules of a set.
/// The journal of `other.test` turns `mail` into an address and deletes its cut `iot`, and an
/// MX of `example.test` names `mail.other.test`. A forward under `iot.other.test` then breaks
/// the replay of `other.test`. The start stops it, and keeps the replay of `example.test`.
#[test]
fn a_replay_that_the_start_does_not_keep_counts_as_stopped() {
    let (dir, manager, _live) = serving();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                   300)\n\
                   @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n\
                   iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
    let zone_toml = &meta("other.test");
    let batch = vec![
        files("zone.toml", zone_toml),
        files("records.zone", records),
    ];
    generation(&manager, "add-other", Payload::Batch(batch), 120);
    let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
    for (name, rest, owner) in [
        (
            "o1",
            &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0][..],
            &b"\x04mail"[..],
        ),
        ("o2", &address[..], b"\x04mail"),
        ("o3", &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0][..], b"\x03iot"),
    ] {
        let change = update_in(OTHER, rest, owner);
        manager
            .submit_update(command_other(name, change), 200)
            .unwrap();
    }
    let mx = command("e1", mx_at_other_mail());
    manager.submit_update(mx, 202).unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    let forward = super::super::tests::replace("server.toml", forward);
    generation_of_files(&manager, "forward", forward, 300);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
}

/// Where the replayed set is refused, the zones go in one at a time: the zone that breaks a
/// check is stopped, and a zone that has nothing to do with it keeps its replay.
#[test]
fn a_refused_set_keeps_the_replay_of_an_unrelated_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        super::super::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager.submit_update(command("u1", delete), 200).unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o1", more), 201)
        .unwrap();
    generation_of_files(
        &manager,
        "forward",
        super::super::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        260,
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(other_test(), 1)]);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0, example_test());
    assert!(
        manager.head(&example_test()).is_none(),
        "no head for the stopped zone"
    );
    let again = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
        b"\x05again",
    );
    manager
        .submit_update(command_other("o2", again), 300)
        .unwrap();
}

/// A zone `<label>.test` with a cut at `iot`, added by a generation at `now`.
fn add_cut_zone(manager: &ConfigManager, label: &str, now: i64) {
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-{label}"),
        Payload::Batch(vec![
            files("zone.toml", meta(&format!("{label}.test"))),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. \
                     (1 3600 600 604800 300)\n@ IN NS ns.{label}.test.\n\
                     ns IN A 192.0.2.3\niot IN NS ns.iot.{label}.test.\n\
                     ns.iot IN A 192.0.2.53\n"
                ),
            ),
        ]),
        now,
    );
}

/// An update of `<label>.test` that deletes its cut at `iot`, then a generation with a
/// `[[forward]]` under the cut of each zone in `labels`. The generation is checked against its
/// files alone, which still hold the cuts. The replay of each of those zones at the start then
/// breaks a check.
fn forward_under_deleted_cuts(manager: &ConfigManager, labels: &[&str]) {
    let mut forwards = String::new();
    for (at, label) in labels.iter().enumerate() {
        let apex = [
            &[u8::try_from(label.len()).unwrap()],
            label.as_bytes(),
            b"\x04test\x00",
        ]
        .concat();
        let zone = format!("{label}-test");
        let command = Command {
            id: id(&format!("cut-{label}")),
            origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new(&zone).unwrap(),
                update: update_in(&apex, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot"),
                sender: sender(),
                transport: Transport::Tcp,
            },
        };
        let now = 230 + i64::try_from(at).unwrap();
        manager.submit_update(command, now).unwrap();
        forwards.push_str(&format!(
            "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
        ));
    }
    generation_of_files(
        manager,
        "forward",
        super::super::tests::replace("server.toml", &forwards),
        260,
    );
}

/// Where two zones each break a check, the pass one zone at a time runs again over the zones it
/// refused. `example.test` needs the replay of `other.test`, which comes later in the order, so
/// the first pass refuses it and the second keeps it. With two zones that break a check,
/// leaving one zone out cannot do it. Only `third.test` and `fourth.test` are stopped.
#[test]
fn a_zone_that_needs_a_later_zone_keeps_its_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete_alias), 200)
        .unwrap();
    let address = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
        b"\x04mail",
    );
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    manager
        .submit_update(command("e1", update(&mx, b"\x02mx")), 202)
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third", "fourth"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
    kept.sort();
    assert_eq!(
        kept,
        [example_test(), other_test()],
        "{:?}",
        replayed.stopped
    );
    let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
    stopped.sort_unstable();
    assert_eq!(stopped, ["fourth-test", "third-test"]);
    assert!(serves(&live, "mx"));
    manager
        .submit_update(command("e2", add("a", 1)), 300)
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o3", more), 301)
        .unwrap();
}

/// A start over `dir` in the order of `restarted`, with the settings of `server` in place of
/// those of the generation. No generation holds a set that its check refuses, so a test of what
/// the start itself checks builds that set here.
fn started_with_server(
    dir: &tempfile::TempDir,
    server: &str,
) -> (Arc<Live>, Result<Replayed, super::super::CommandError>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(190).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let mut snapshot = manager.snapshot_of(running).unwrap();
    let raw: crate::raw::Server = toml::from_str(server).unwrap();
    let path = std::path::Path::new(crate::server::FILE);
    snapshot.server = crate::server::Server::validate(raw, path).unwrap();
    let replayed = manager.replay_and_publish(snapshot, |snapshot| {
        live.publish(snapshot);
        Ok::<(), super::super::CommandError>(())
    });
    (live, replayed)
}

/// The start runs the checks across the files on the set that it serves. A forward inside
/// `example.test`, which has no journal and no cut there, breaks one with no zone replayed. So
/// the start is refused, and publishes nothing. Where the journal of the zone is damaged, the
/// start stops the zone. The zone counts by its name alone, and the start serves the set.
#[test]
fn the_start_refuses_a_set_that_breaks_a_check_at_its_files() {
    let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
    let (dir, manager, _live) = serving();
    drop(manager);
    let (live, refused) = started_with_server(&dir, forward);
    let error = refused.expect_err("the zone answers the name of the forward");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
    let dir = damaged_journal();
    let (live, started) = started_with_server(&dir, forward);
    assert_eq!(started.unwrap().stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// The passes of the start read each replayed zone that a set does not keep as stopped.
/// `example.test` and `other.test` each take a cut at `iot` through an update, and a forward
/// sits at each cut. `third.test` and `fourth.test` lose their cut at `iot`, under a forward
/// too. A pass that read a zone not yet kept at its files found the forward of that zone inside
/// it. Then every set with both zones that break a check was refused, and all four zones were
/// stopped. Now the two zones with their new cuts keep their replays.
#[test]
fn the_passes_of_the_start_count_a_zone_not_yet_kept_as_stopped() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .submit_update(command("e1", update(&cut, b"\x03iot")), 200)
        .unwrap();
    manager
        .submit_update(command_other("o1", update_in(OTHER, &cut, b"\x03iot")), 201)
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third", "fourth"]);
    drop(manager);
    let mut forwards = String::new();
    for label in ["example", "other", "third", "fourth"] {
        forwards.push_str(&format!(
            "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
        ));
    }
    let (_live, started) = started_with_server(&dir, &forwards);
    let replayed = started.unwrap();
    let mut kept: Vec<_> = replayed
        .replayed
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    kept.sort_unstable();
    assert_eq!(
        kept,
        ["example-test", "other-test"],
        "{:?}",
        replayed.stopped
    );
    let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
    stopped.sort_unstable();
    assert_eq!(stopped, ["fourth-test", "third-test"]);
}

/// A `[[forward]]` at `iot.example.test`, a name inside `example.test` without a cut.
const FORWARD: &str = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";

/// An update of `example.test` that adds a cut at `iot`, then a generation with [`FORWARD`].
fn forward_at_added_cut(manager: &ConfigManager) {
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .submit_update(command("cut", update(&cut, b"\x03iot")), 200)
        .unwrap();
    let forward = super::super::tests::replace("server.toml", FORWARD);
    generation(manager, "forward", forward, 260);
}

/// A forward at a cut that an update added passes, because the check of the generation reads
/// the zone with its journal replayed. A check of the files alone refuses it, as an earlier
/// build did. The next start serves the forward and the cut.
#[test]
fn a_forward_at_a_cut_that_an_update_added_passes() {
    let (dir, manager, _live) = serving();
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    let forward = super::super::tests::replace("server.toml", FORWARD);
    let error = manager
        .submit(super::super::tests::command("files", forward), 150)
        .expect_err("the files hold no cut at iot");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    forward_at_added_cut(&manager);
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    let snapshot = live.snapshot();
    assert_eq!(snapshot.server.forwards().iter().count(), 1);
    let iot = dns_proto::Name::from_text("iot.example.test").unwrap();
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.stopped().is_none() && zone.cut_at_or_above(&iot).is_some());
}

/// A generation that adds a stub zone at `iot.<apex>`, whose server is inside it.
fn stub_at_iot(apex: &str) -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/iot-stub/{name}")),
        content,
    };
    Payload::Batch(vec![
        file(
            "zone.toml",
            format!("name = \"iot.{apex}\"\nkind = \"stub\"\n"),
        ),
        file(
            "records.zone",
            format!("iot.{apex}. 300 IN NS ns.iot.{apex}.\nns.iot.{apex}. 300 IN A 192.0.2.53\n"),
        ),
    ])
}

/// A stub at a cut that an update added passes, as a forward there does: the check of the
/// generation reads the zones with their journals replayed, and a check of the files alone
/// refuses it. The checkpoint of the zone then lands, and the next start serves the stub and
/// the cut.
#[test]
fn a_stub_at_a_cut_that_an_update_added_passes() {
    let (dir, manager, _live) = serving();
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    let error = manager
        .submit(
            super::super::tests::command("files", stub_at_iot("example.test")),
            150,
        )
        .expect_err("the files hold no cut at iot");
    assert!(error.to_string().contains("inside the zone"), "{error}");
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .submit_update(command("cut", update(&cut, b"\x03iot")), 200)
        .unwrap();
    generation(&manager, "stub", stub_at_iot("example.test"), 260);
    assert!(matches!(
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
            .unwrap(),
        crate::Checkpointed::Made(_)
    ));
    drop(manager);
    let (_manager, live, _replayed) = restarted(&dir);
    let snapshot = live.snapshot();
    let iot = dns_proto::Name::from_text("www.iot.example.test").unwrap();
    assert!(
        snapshot.stubs.covering(&iot).is_some(),
        "the stub is served"
    );
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.cut_at_or_above(&iot).is_some(), "the cut is served");
}

/// An update that deletes the cut over a stub inside the zone is refused, because the zone
/// would then answer the names of the stub itself. The cut and the stub stay.
#[test]
fn an_update_that_removes_the_cut_over_a_stub_is_refused() {
    let (_dir, manager, live) = serving();
    add_cut_zone(&manager, "third", 121);
    generation(&manager, "stub", stub_at_iot("third.test"), 130);
    let command = Command {
        id: id("cut-third"),
        origin: ChangeOrigin::DynamicUpdate {
            zone: String::from("third-test"),
        },
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("third-test").unwrap(),
            update: update_in(
                b"\x05third\x04test\x00",
                &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0],
                b"\x03iot",
            ),
            sender: sender(),
            transport: Transport::Tcp,
        },
    };
    let refused = manager
        .submit_update(command, 230)
        .expect_err("the cut over a stub");
    let said = format!("{refused:?}");
    assert!(said.contains("inside the zone third-test"), "{said}");
    let iot = dns_proto::Name::from_text("www.iot.third.test").unwrap();
    let snapshot = live.snapshot();
    assert!(snapshot.stubs.covering(&iot).is_some());
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.cut_at_or_above(&iot).is_some(), "the cut stays");
}

/// The journal of the zone of such a forward is damaged. A change of `server.toml` still
/// passes, because the check reads the zone that it stops by its name alone. The start then
/// stops that zone, and serves `other.test`.
#[test]
fn a_damaged_zone_under_such_a_forward_stops_alone() {
    let (dir, manager, live) = serving();
    add_other(&manager);
    manager
        .submit_update(command("a", add("a", 1)), 190)
        .unwrap();
    forward_at_added_cut(&manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let toml = super::super::tests::replace("server.toml", &format!("{FORWARD}# a change\n"));
    generation(&manager, "server", toml, 270);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    let other = dns_proto::Name::from_text("ns.other.test").unwrap();
    assert!(
        live.snapshot()
            .zones
            .covering(&other)
            .is_some_and(|zone| zone.stopped().is_none())
    );
}

/// The recovery finishes a generation left staged by a crash before the flip. It checks the
/// generation with the journals replayed to the marks that the generation records. So a staged
/// copy of such a forward is activated. Staged with no marks, the zone has no anchor and stays
/// at its files, so the same copy is written off.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_checks_a_staged_generation_with_its_own_marks() {
    for marked in [true, false] {
        let (_dir, manager, _live) = serving();
        forward_at_added_cut(&manager);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let marks = match marked {
            true => crate::generation::Marks {
                zones: record.journals.clone(),
                unmarked: record.unmarked.clone(),
                thaws: Vec::new(),
                moves: Vec::new(),
            },
            false => crate::generation::Marks::default(),
        };
        let files = manager.current_files(Some(running)).unwrap();
        let Outcome::Recorded(revision) = manager
            .control
            .record(&id("staged"), &ChangeOrigin::Filesystem, "a copy", 300)
            .unwrap()
        else {
            panic!("a new identifier");
        };
        let staged = manager
            .generations
            .stage_with_marks(revision, Some(running), &files, Vec::new(), marks)
            .unwrap();
        let bytes = staged.generation().to_bytes().unwrap();
        drop(staged);
        manager.control.stage_again_for_tests(&id("staged"), &bytes);
        let recovered = manager.recover(310).unwrap();
        let current = manager.generations.current().unwrap();
        if marked {
            assert_eq!(recovered.finished, [id("staged")]);
            assert_eq!(current, Some(revision));
        } else {
            assert_eq!(recovered.unfinishable.len(), 1);
            assert!(
                recovered.unfinishable[0].1.contains("forward"),
                "{recovered:?}"
            );
            assert_eq!(current, Some(running));
        }
    }
}

/// `zone.toml` of `example.test` with a second update rule, and the same apex.
fn policy_meta() -> String {
    format!(
        "{ZONE_META}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [\"*.example.test\"]\n\
         types = [\"A\"]\n"
    )
}

/// Stage `files` over `parent` with `marks` as the command `staged`, and stop there, as a crash
/// before the flip does. Gives the revision of the staged generation.
#[cfg(debug_assertions)]
fn left_staged(
    manager: &ConfigManager,
    parent: u64,
    files: &crate::generation::FileSet,
    marks: crate::generation::Marks,
) -> u64 {
    let Outcome::Recorded(revision) = manager
        .control
        .record(&id("staged"), &ChangeOrigin::Filesystem, "an edit", 300)
        .unwrap()
    else {
        panic!("a new identifier");
    };
    let staged = manager
        .generations
        .stage_with_marks(revision, Some(parent), files, Vec::new(), marks)
        .unwrap();
    let bytes = staged.generation().to_bytes().unwrap();
    drop(staged);
    manager.control.stage_again_for_tests(&id("staged"), &bytes);
    revision
}

/// Rewrite the `zone.toml` of `example.test` in the generation of `revision` on the disk, with
/// the same apex, so it no longer matches its manifest.
fn rewrite_zone_toml(manager: &ConfigManager, revision: u64) {
    let meta = manager
        .generations
        .directory(revision)
        .join("zones/example-test/zone.toml");
    std::fs::remove_file(&meta).unwrap();
    std::fs::write(&meta, format!("{ZONE_META}# rewritten\n")).unwrap();
}

/// The marks that `revision` records.
fn marks_of(manager: &ConfigManager, revision: u64) -> crate::generation::Marks {
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    crate::generation::Marks {
        zones: record.journals,
        unmarked: record.unmarked,
        thaws: Vec::new(),
        moves: Vec::new(),
    }
}

/// The recovery refuses a staged set that breaks a rule at its files, where no journal mends
/// it. The staged files give `example.test` an MX at `mail.other.test`, which the files of
/// `other.test` hold as an alias, and no journal changes it. The parent stays current. The
/// control: an MX at the address `ns.other.test` is activated.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_refuses_a_staged_set_that_breaks_a_rule_at_its_files() {
    for (target, refused) in [("mail", true), ("ns", false)] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let running = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        let records = format!("{ZONE_RECORDS}mx IN MX 10 {target}.other.test.\n");
        files.insert(
            std::path::PathBuf::from("zones/example-test/records.zone"),
            (records.into_bytes(), crate::generation::Scope::Shared),
        );
        let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(310).unwrap();
        let current = manager.generations.current().unwrap();
        if refused {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(reason.contains("is an alias"), "{reason}");
            assert_eq!(current, Some(running));
        } else {
            assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
            assert_eq!(current, Some(revision));
        }
    }
}

/// The start refuses a set at its files that breaks a rule, where no zone replays. The set
/// stands for a generation that an earlier build checked otherwise: `example.test` holds an
/// MX at `mail.other.test`, which the files of `other.test` hold as an alias. Nothing is
/// published. The control: the set of the revision as it is starts.
#[test]
fn the_start_refuses_a_set_at_its_files_that_breaks_a_rule() {
    for broken in [true, false] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        drop(manager);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(250).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let mut unserved = manager.snapshot_of(running).unwrap();
        if broken {
            let text = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
            let apex = dns_proto::Name::from_text("example.test").unwrap();
            let zone = zone::Zone::read(example_test(), apex, &text).unwrap();
            unserved.zones = unserved.zones.with_zones(vec![zone]).unwrap();
        }
        let outcome = manager.replay_and_publish(unserved, |snapshot| {
            live.publish(snapshot);
            Ok::<(), super::super::CommandError>(())
        });
        if broken {
            let error = outcome.expect_err("the files break a rule");
            assert!(error.to_string().contains("is an alias"), "{error}");
            assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
        } else {
            outcome.unwrap();
            assert_eq!(live.revision(), running);
        }
    }
}

/// A rollback to the MX is refused while it lists the zone. The MX of `example.test` at
/// `mail.other.test` passed, because the journal of `other.test` turns `mail` into an address.
/// A rollback to that revision lists `other.test`, which then counts at its files, where
/// `mail` is an alias. So the rollback is refused, and the revision before it stays.
#[test]
fn a_rollback_to_the_mx_is_refused_while_it_lists_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .submit_update(command_other("o1", delete), 200)
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    let with_mx = manager.generations.current().unwrap().unwrap();
    generation(&manager, "note", note(), 310);
    let before = manager.generations.current().unwrap().unwrap();
    let rollback = super::super::tests::command("back", Payload::Rollback { to: with_mx });
    let error = manager
        .submit(rollback, 320)
        .expect_err("the rollback lists other.test");
    assert!(error.to_string().contains("is an alias"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), Some(before));
}

/// A crash before the flip leaves a generation staged, and then the journal of `example.test`
/// is damaged on the disk. Where the generation changes the records of that zone, the recovery
/// refuses it as the write path does, and the parent stays current. Where it changes only
/// `server.toml`, the recovery activates it, and the next start stops the zone. So it does
/// where it changes only the update policy in `zone.toml`: the test of a change reads the
/// records and the apex alone.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_refuses_a_staged_change_of_a_zone_whose_journal_stops() {
    for (path, content) in [
        (
            "zones/example-test/records.zone",
            format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        ),
        ("server.toml", String::from("# staged\n")),
        ("zones/example-test/zone.toml", policy_meta()),
    ] {
        let edits_records = path.ends_with("records.zone");
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        files.insert(
            std::path::PathBuf::from(path),
            (content.into_bytes(), crate::generation::Scope::Shared),
        );
        // The policy is outside the records, and the apex stays, so only the records edit is a
        // change.
        assert_eq!(
            manager
                .zone_unchanged(Some(&record), &files, &example_test())
                .unwrap(),
            !edits_records,
            "{path}"
        );
        let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
        drop(manager);
        let mut journal_bytes = std::fs::read(journal(&dir)).unwrap();
        let at = journal_bytes.len() - 40;
        journal_bytes[at] ^= 0x01;
        std::fs::write(journal(&dir), &journal_bytes).unwrap();
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(310).unwrap();
        let current = manager.generations.current().unwrap();
        if edits_records {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(
                reason.contains("changes, and the next start would stop it"),
                "{reason}"
            );
            assert_eq!(current, Some(running));
            continue;
        }
        assert_eq!(recovered.finished, [id("staged")], "{path}: {recovered:?}");
        assert_eq!(current, Some(revision));
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0, example_test());
    }
}

/// The `zone.toml` of the running generation is rewritten on the disk. The write path refuses
/// every change first, because the running generation does not verify. A generation left
/// staged that does not touch the zone still finishes: its `zone.toml` has the recorded digest,
/// so the test of a change reads no file. The next start replays the journal of the zone.
#[cfg(debug_assertions)]
#[test]
fn a_staged_generation_beside_a_rewritten_zone_toml_finishes() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    let mut files = manager.current_files(Some(running)).unwrap();
    files.insert(
        std::path::PathBuf::from("server.toml"),
        (b"# staged\n".to_vec(), crate::generation::Scope::Shared),
    );
    left_staged(&manager, running, &files, marks_of(&manager, running));
    rewrite_zone_toml(&manager, running);
    let toml = super::super::tests::replace("server.toml", "# refused\n");
    let error = manager
        .submit(super::super::tests::command("refused", toml), 305)
        .expect_err("the running generation does not verify");
    assert!(
        error
            .to_string()
            .contains("does not match what was recorded"),
        "{error}"
    );
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let recovered = manager.recover(310).unwrap();
    assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
}

/// A rollback is the way off a running generation that does not verify. That revision changed
/// only the update policy of `example.test`, and its `zone.toml` is then rewritten on the disk.
/// The rollback to the revision before activates, live and from a crash before its flip. A
/// rollback marks nothing from the parent, so a parent file that does not verify counts its
/// zone as changed rather than refusing.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_off_a_rewritten_zone_toml_activates() {
    for live in [true, false] {
        let (dir, manager, _live) = serving();
        let before = manager.generations.current().unwrap().unwrap();
        let policy = super::super::tests::replace("zones/example-test/zone.toml", &policy_meta());
        generation(&manager, "policy", policy, 150);
        let running = manager.generations.current().unwrap().unwrap();
        rewrite_zone_toml(&manager, running);
        if live {
            let back = Payload::Rollback { to: before };
            manager
                .submit(super::super::tests::command("back", back), 160)
                .unwrap();
            assert_ne!(manager.generations.current().unwrap(), Some(running));
            continue;
        }
        let files = manager.files_of(before).unwrap();
        let revision = left_staged(&manager, running, &files, Default::default());
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(170).unwrap();
        assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
        assert_eq!(manager.generations.current().unwrap(), Some(revision));
    }
}

/// A policy edit of `example.test` left staged, over a parent whose `zone.toml` is then
/// rewritten on the disk. The staged file differs from the parent's, and the parent's does not
/// verify. The recovery computes no marks, so it counts the zone as changed. With its journal
/// whole, the generation finishes. With its journal damaged, the zone changes and its journal
/// stops, so the recovery writes the command off, and the parent stays current.
///
/// The arm of a rollback that counts such a zone as changed has no such test. A rollback marks
/// only an empty journal that reads, and such a journal replays, so its refusal never fires.
#[cfg(debug_assertions)]
#[test]
fn a_staged_policy_edit_over_a_rewritten_zone_toml_counts_as_a_change() {
    for damaged in [false, true] {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        files.insert(
            std::path::PathBuf::from("zones/example-test/zone.toml"),
            (policy_meta().into_bytes(), crate::generation::Scope::Shared),
        );
        let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
        rewrite_zone_toml(&manager, running);
        drop(manager);
        if damaged {
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            let at = bytes.len() - 40;
            bytes[at] ^= 0x01;
            std::fs::write(journal(&dir), &bytes).unwrap();
        }
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(310).unwrap();
        let current = manager.generations.current().unwrap();
        if damaged {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(reason.contains("changes, and the next start"), "{reason}");
            assert_eq!(current, Some(running));
        } else {
            assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
            assert_eq!(current, Some(revision));
        }
    }
}

/// A rollback lists the zone of such a forward and serves its files, which lack the
/// cut. So a rollback to the generation of the forward is refused while it lists the zone.
#[test]
fn a_rollback_that_lists_the_zone_of_such_a_forward_is_refused() {
    let (_dir, manager, _live) = serving();
    forward_at_added_cut(&manager);
    let to = manager.generations.current().unwrap().unwrap();
    let toml = super::super::tests::replace("server.toml", "# no forward\n");
    generation(&manager, "no-forward", toml, 270);
    let error = manager
        .submit(
            super::super::tests::command("back", Payload::Rollback { to }),
            280,
        )
        .expect_err("the files of the zone hold no cut");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
}

/// The reconcile of the start can publish a revision before the replay. Where the final check
/// of the start then refuses the set, the start ends there. The revision of the reconcile stays
/// live, with the head that its check set, and the replay settles nothing. No generation of
/// this build gives that set, so the test hands the start a forward inside `other.test`, which
/// has no journal and serves its files.
#[test]
fn a_start_refused_after_its_reconcile_keeps_what_the_reconcile_published() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    manager
        .submit_update(command("a", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(250).unwrap();
    generation(&manager, "reconcile", note(), 260);
    let published = live.revision();
    let head = manager.head(&example_test());
    assert!(matches!(head, Some(Head::At { .. })), "{head:?}");
    let mut snapshot = manager.snapshot_of(published).unwrap();
    let forward = "[[forward]]\nsuffix = \"x.other.test\"\nto = [\"192.0.2.53\"]\n";
    let raw: crate::raw::Server = toml::from_str(forward).unwrap();
    let path = std::path::Path::new(crate::server::FILE);
    snapshot.server = crate::server::Server::validate(raw, path).unwrap();
    let error = manager
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), super::super::CommandError>(())
        })
        .expect_err("the files of other.test answer the name of the forward");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    assert_eq!(live.revision(), published);
    assert!(live.snapshot().server.forwards().iter().count() == 0);
    assert!(serves(&live, "a"));
    assert_eq!(manager.head(&example_test()), head);
    assert!(manager.zone_states(&live.snapshot()).is_empty());
}

/// The replay of the start holds the lock of the applier until the heads are set: an update
/// sent while the replayed snapshot is published waits, and then finds the zone served
/// holding its journal. A second start replays it.
#[test]
fn an_update_waits_for_the_replay_of_the_start() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(190).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let (sent, done) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let manager = &manager;
        manager
            .replay_and_publish(snapshot, |snapshot| {
                scope.spawn(move || {
                    let outcome = manager.submit_update(command("u2", add("b", 2)), 300);
                    sent.send(outcome).unwrap();
                });
                std::thread::sleep(Duration::from_millis(200));
                assert!(done.try_recv().is_err(), "the update ran inside the replay");
                live.publish(snapshot);
                Ok::<(), super::super::CommandError>(())
            })
            .unwrap();
    });
    assert!(matches!(done.recv().unwrap(), Ok(UpdateDone::Applied)));
    assert!(serves(&live, "a") && serves(&live, "b"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert!(serves(&live, "a") && serves(&live, "b"));
}

/// Damage inside the frames that the marks of the revision name is reported as damage, not
/// as a journal that does not hold its marks.
#[test]
fn damage_inside_the_marks_is_reported_as_damage() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

/// An empty journal that no revision marks needs no first revision in the ledger: the zone
/// replays nothing, serves its files, and takes the next update on that journal.
#[test]
fn an_empty_journal_needs_no_first_revision() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::zones::DIR);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    drop(Journal::create(&zones_dir, &header).unwrap());
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.replayed.is_empty());
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    let (_, reading) = Journal::open(&zones_dir, &example_test()).unwrap();
    assert_eq!(
        reading.header.id, header.id,
        "the update took the same journal"
    );
}

/// A generation that puts `extra` after the records of `example.test` in its file.
fn with_records(manager: &ConfigManager, extra: &str) {
    generation(
        manager,
        "records",
        super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}{extra}"),
        ),
        110,
    );
}

/// An MX record of preference 10 that names `mail` in the zone `apex`, in wire form from the
/// type on.
fn mx_to(apex: &[u8]) -> Vec<u8> {
    let target = [b"\x04mail".as_slice(), apex].concat();
    let length = u8::try_from(2 + target.len()).unwrap();
    let mut rest = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, length, 0, 10];
    rest.extend_from_slice(&target);
    rest
}

/// Updates build two zones whose replays need each other: each names the mail host of the
/// other once that host is an address. Neither passes alone, so where a third zone breaks a
/// check, the passes stall, and the set with every zone but the third is kept.
#[test]
fn zones_whose_replays_need_each_other_keep_them() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    need_each_other(&manager);
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
    kept.sort();
    assert_eq!(
        kept,
        [example_test(), other_test()],
        "{:?}",
        replayed.stopped
    );
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
    assert!(serves(&live, "mx"));
    manager
        .submit_update(command("e4", add("a", 1)), 300)
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o4", more), 301)
        .unwrap();
}

/// An update before the replay of the start sets a head. Where the replay then stops that zone,
/// the head becomes unsettled, so the next update is refused rather than written onto files
/// that do not hold the update before it.
#[test]
fn a_stopped_zone_loses_the_head_of_an_update_before_the_replay() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    with_records(&manager, "mail IN A 192.0.2.25\n");
    manager
        .submit_update(
            command("e1", update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail")),
            200,
        )
        .unwrap();
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
    alias.extend_from_slice(b"\x02ns\x07example\x04test\x00");
    manager
        .submit_update(command("e2", update(&alias, b"\x04mail")), 201)
        .unwrap();
    drop(manager);
    // A start whose reconcile published the files, and an update of `other.test` before the
    // replay takes the lock: its MX names `mail.example.test`, an address in the files.
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(190).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    live.publish(super::super::tests::served_of(&manager, running));
    let snapshot = manager.snapshot_of(running).unwrap();
    let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
    manager.submit_update(command_other("o1", mx), 250).unwrap();
    let replayed = manager
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), super::super::CommandError>(())
        })
        .unwrap();
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0, other_test());
    let next = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    let refused = manager.submit_update(command_other("o2", next), 300);
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("is stopped")
        ),
        "{refused:?}"
    );
    assert!(matches!(
        manager.head(&other_test()),
        Some(Head::Unsettled { .. })
    ));
}

/// The update `update` of the zone `<label>.test`.
fn command_in(label: &str, name: &str, update: Update<'static>) -> Command {
    let zone = format!("{label}-test");
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new(&zone).unwrap(),
            update,
            sender: sender(),
            transport: Transport::Tcp,
        },
    }
}

/// The updates that make `example.test` and `other.test` need each other's replay: each
/// turns its `mail` from an alias into an address, and each names the other's `mail` in an
/// MX record once that host is an address.
fn need_each_other(manager: &ConfigManager) {
    with_records(manager, "mail IN CNAME ns.example.test.\n");
    let delete_alias = || [0, 5, 0, 255, 0, 0, 0, 0, 0, 0];
    let address = |last: u8| [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    manager
        .submit_update(command("e1", update(&delete_alias(), b"\x04mail")), 200)
        .unwrap();
    manager
        .submit_update(command("e2", update(&address(25), b"\x04mail")), 201)
        .unwrap();
    let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
    manager.submit_update(command_other("o1", mx), 202).unwrap();
    let alias = update_in(OTHER, &delete_alias(), b"\x04mail");
    manager
        .submit_update(command_other("o2", alias), 203)
        .unwrap();
    let other_address = update_in(OTHER, &address(26), b"\x04mail");
    manager
        .submit_update(command_other("o3", other_address), 204)
        .unwrap();
    manager
        .submit_update(command("e3", update(&mx_to(OTHER), b"\x02mx")), 205)
        .unwrap();
}

/// Whether a zone in the live snapshot holds a record at `name`.
fn holds_name(live: &Live, name: &str) -> bool {
    let name = dns_proto::Name::from_text(name).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The zone left out of the set keeps the refusal of the whole set as its reason, which is
/// the set the start serves with that zone in it. `third.test` names `mail.example.test` in
/// an MX record too, so its last pass met that host as an alias, which the start does not
/// serve. Its reason names the forward under its deleted cut.
#[test]
fn the_zone_left_out_keeps_the_reason_of_the_whole_set() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    need_each_other(&manager);
    let third_mx = update_in(
        b"\x05third\x04test\x00",
        &mx_to(b"\x07example\x04test\x00"),
        b"\x02mx",
    );
    manager
        .submit_update(command_in("third", "t-mx", third_mx), 210)
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
    let reason = &replayed.stopped[0].1;
    assert!(reason.contains("across the files"), "{reason}");
    assert!(!reason.contains("alias"), "{reason}");
}

/// The set that leaving one zone out keeps holds the zones that the passes kept before it.
/// `fourth.test` passes alone in the first pass, the two zones that need each other stall,
/// and `third.test` is left out.
#[test]
fn leaving_a_zone_out_keeps_the_zones_of_the_passes() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    need_each_other(&manager);
    let k = update_in(
        b"\x06fourth\x04test\x00",
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 99],
        b"\x01k",
    );
    manager
        .submit_update(command_in("fourth", "f1", k), 210)
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(holds_name(&live, "k.fourth.test"), "{:?}", replayed.stopped);
    assert!(serves(&live, "mx"));
    let k2 = update_in(
        b"\x06fourth\x04test\x00",
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 98],
        b"\x02k2",
    );
    manager
        .submit_update(command_in("fourth", "f2", k2), 300)
        .unwrap();
    assert!(holds_name(&live, "k.fourth.test") && holds_name(&live, "k2.fourth.test"));
}

/// A head that is unsettled before the replay stays unsettled: the disk can lack the frame
/// that the replay read, so the zone takes no further update in this process.
#[test]
fn an_unsettled_head_stays_unsettled_through_the_replay() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::zones::DIR),
        &example_test(),
    )
    .unwrap();
    let known = JournalPlace {
        journal: reading.header.id.octets(),
        sequence: 0,
    };
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"));
    let refused = manager.submit_update(command("u2", add("b", 2)), 300);
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
        ),
        "{refused:?}"
    );
}

/// Two updates, then one octet flipped inside the second frame, so the start finds the journal
/// damaged.
fn damaged_journal() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    dir
}

/// What the live snapshot says about `example.test`: `None` where it holds no such zone,
/// `Some(None)` where the zone answers, and `Some(Some(reason))` where the zone is stopped.
fn stop_of(live: &Live) -> Option<Option<String>> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .map(|zone| zone.stopped().map(str::to_owned))
}

/// A zone that the start stops keeps the stop, with its reason, through a later generation.
/// The stop goes with the zone once a generation deletes it. A zone made again over the kept
/// damaged journal is stopped again by the check of that generation, as the start would.
#[test]
fn a_stopped_zone_stays_stopped_through_a_generation() {
    let dir = damaged_journal();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let reason = stop_of(&live).flatten().expect("the zone is stopped");
    assert!(reason.contains("damaged"), "{reason}");
    generation(&manager, "note", note(), 300);
    assert_eq!(stop_of(&live), Some(Some(reason.clone())));
    assert_eq!(
        manager.zone_states(&live.snapshot()),
        [(
            example_test(),
            ZoneState::Stopped,
            Arc::from(reason.as_str())
        )]
    );
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        310,
    );
    assert_eq!(stop_of(&live), None);
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]),
        320,
    );
    let again = stop_of(&live)
        .flatten()
        .expect("the zone made again is stopped");
    assert!(again.contains("damaged"), "{again}");
}

/// A stop alone is published. The reconcile of the start publishes the zone stopped for its
/// damaged journal before the replay, as its check reads it. The replay of the start replays
/// no zone, and publishes the stop again.
#[test]
fn a_stop_alone_is_published() {
    let dir = damaged_journal();
    let (_manager, live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "note", note(), 250);
        let live = manager.live.as_ref().expect("a live pointer");
        assert!(matches!(stop_of(live), Some(Some(_))), "before the replay");
    });
    assert!(replayed.replayed.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// A stopped zone refuses an update with its own reason, even once its journal is gone, so
/// nothing is written onto files that can lack an answered update.
#[test]
fn a_stopped_zone_takes_no_update() {
    let dir = damaged_journal();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    std::fs::rename(journal(&dir), journal(&dir).with_extension("aside")).unwrap();
    let refused = manager.submit_update(command("u3", add("c", 3)), 300);
    assert!(
        matches!(&refused, Err(UpdateFailed::Failed { reason }) if reason.contains("stopped")),
        "{refused:?}"
    );
    assert!(!journal(&dir).exists());
}

/// Every path that checks a set reads the `node.toml` of its revision in the check of an ANAME
/// behind a forward. A zone whose ANAME target goes to a `[[forward]]` is
/// refused while `allow_recursion` is the default and the zone answers everybody, and it passes
/// once `allow_recursion` holds everybody. Under the open list:
/// - the check of a generation whose zones replay a journal passes;
/// - an update passes;
/// - the start passes;
/// - the check after a remake passes.
///
/// An edit of `node.toml` that narrows the list again is refused, and so is a start of the same
/// files under a narrow `node.toml`. Each of them would refuse with the default `node.toml` in
/// place of the one of its revision.
#[test]
fn every_path_holds_an_aname_behind_a_forward_to_node_toml() {
    let (dir, manager, _live) = serving();
    // A journal, so the check of each generation replays it.
    update_n(&manager, 0, 105);
    generation(
        &manager,
        "forward",
        super::super::tests::replace(
            "server.toml",
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
             to = [\"192.168.1.1\"]\n",
        ),
        110,
    );
    let other = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let zone = || {
        Payload::Batch(vec![
            other(
                "zone.toml",
                "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            other(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME lb.example.net.\n",
            ),
        ])
    };
    let refusal = |error: CommandError| {
        let said = error.to_string();
        assert!(
            said.contains("goes to the [[forward]] for example.net.")
                && said.contains("allow_recursion does not cover"),
            "{said}"
        );
    };
    refusal(
        manager
            .submit(super::super::tests::command("refused", zone()), 120)
            .expect_err("the default allow_recursion"),
    );
    let open = "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n";
    generation(
        &manager,
        "open",
        super::super::tests::replace("node.toml", open),
        130,
    );
    generation(&manager, "zone", zone(), 140);
    // The check of an update reads the node of the revision in force.
    update_n(&manager, 1, 145);
    refusal(
        manager
            .submit(
                super::super::tests::command(
                    "narrow",
                    super::super::tests::replace("node.toml", ""),
                ),
                150,
            )
            .expect_err("allow_recursion narrowed again"),
    );
    // The start reads the node of the revision that it starts.
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    // The same files under a narrow `node.toml`, as a build before the rule took them, refuse
    // the start.
    let running = manager.generations.current().unwrap().unwrap();
    let mut narrow = manager.snapshot_of(running).unwrap();
    narrow.node = crate::node::Node::default();
    let refused = manager
        .replay_and_publish(narrow, |_| Ok::<(), CommandError>(()))
        .expect_err("a narrow node.toml");
    refusal(refused);
    drop(manager);
    // The check after a remake reads it too: a damaged tail stops the zone at the start, and
    // the remake of its journal is decided.
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    drop(manager);
    let decided = stopped(&dir).decide_cut(&example_test(), None);
    assert!(decided.is_ok(), "{decided:?}");
}

/// The same paths with a narrow `node.toml`, so that a path that read no node would pass what
/// they refuse. `other.test` holds `@ ANAME t.other.test.`, which its own zone answers.
/// - An update that makes `t` an alias of a name behind the forward is refused with the
///   default `allow_recursion`, and passes once the list is open.
/// - A narrow list put in force by a check of the files alone, as a build before the rule made
///   it, leaves the journal holding that alias. The start then stops `other.test` for the rule.
/// - The check after a cut of that journal, damaged at its tail, keeps the alias, and is
///   refused.
///
/// Review asked for a narrow failure beside each open success.
#[test]
fn every_path_refuses_an_aname_behind_a_forward_under_a_narrow_node_toml() {
    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "forward",
        super::super::tests::replace(
            "server.toml",
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
             to = [\"192.168.1.1\"]\n",
        ),
        110,
    );
    let other = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            other("zone.toml", &meta("other.test")),
            other(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME t.other.test.\n",
            ),
        ]),
        120,
    );
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    alias.extend_from_slice(b"\x02lb\x07example\x03net\x00");
    let update = |name: &str| command_other(name, update_in(OTHER, &alias, b"\x01t"));
    let refused = manager
        .submit_update(update("u-narrow"), 200)
        .expect_err("the default allow_recursion");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(
        refused
            .to_string()
            .contains("allow_recursion does not cover"),
        "{refused}"
    );
    let open = "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n";
    generation(
        &manager,
        "open",
        super::super::tests::replace("node.toml", open),
        210,
    );
    assert_eq!(
        manager.submit_update(update("u-open"), 220).unwrap(),
        UpdateDone::Applied
    );
    generation_of_files(
        &manager,
        "narrow-files",
        super::super::tests::replace("node.toml", ""),
        230,
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    let stops: Vec<_> = replayed
        .stopped
        .iter()
        .filter(|(id, reason)| {
            id.as_str() == "other-test" && reason.contains("allow_recursion does not cover")
        })
        .collect();
    assert_eq!(stops.len(), 1, "{:?}", replayed.stopped);
    drop(manager);
    // A damaged tail stops the zone for its journal at the next start, and the cut keeps
    // every whole transaction, the alias included.
    let path = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("other-test")
        .join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(id, _)| id.as_str() == "other-test"),
        "{:?}",
        replayed.stopped
    );
    drop(manager);
    let decided = stopped(&dir).decide_cut(&other_test(), None);
    assert!(
        decided
            .as_ref()
            .is_err_and(|error| error.to_string().contains("allow_recursion does not cover")),
        "{decided:?}"
    );
}

/// The check of an update reads a zone stopped for its journal by its name alone. An update of
/// `other.test` makes the target of its ANAME an alias into the cut `lab` of `example.test`.
/// Where `example.test` is served, the chain leaves at the cut. The server has no route, so the
/// update is refused. Where the start stopped `example.test` for a damaged journal, the chain
/// ends in it, and the update passes.
#[test]
fn an_update_reads_a_stopped_zone_by_its_name() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for damaged in [false, true] {
        let (dir, manager, _live) = serving();
        let delegated = format!("{ZONE_RECORDS}lab IN NS ns.example.org.\n");
        let records = super::super::tests::replace("zones/example-test/records.zone", &delegated);
        generation(&manager, "cut", records, 110);
        let other = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "add-other",
            Payload::Batch(vec![
                other("zone.toml", &meta("other.test")),
                other(
                    "records.zone",
                    "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                     300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME t.other.test.\n",
                ),
            ]),
            120,
        );
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        if damaged {
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            let at = bytes.len() - 40;
            bytes[at] ^= 0x01;
            std::fs::write(journal(&dir), &bytes).unwrap();
        }
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), usize::from(damaged));
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 22];
        alias.extend_from_slice(b"\x03www\x03lab\x07example\x04test\x00");
        let outcome =
            manager.submit_update(command_other("o1", update_in(OTHER, &alias, b"\x01t")), 300);
        if damaged {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        } else {
            let error = outcome.expect_err("no route reaches the cut");
            assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
            assert!(error.to_string().contains("No route"), "{error}");
        }
    }
}

/// An edit of the records after an update lists the zone as unmarked. The start then serves the
/// edited files, which a generation of the process before served, and does not stop it. Two
/// updates, so that the end of the journal is its last transaction and not its first.
#[test]
fn a_records_edit_after_an_update_leaves_the_zone_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("unmarked"));
    assert_eq!(stop_of(&live), Some(None));
    assert!(serves(&live, "host"));
    assert!(!serves(&live, "a"));
    generation(&manager, "note", note(), 300);
    assert_eq!(
        stop_of(&live),
        Some(None),
        "a later generation does not stop it"
    );
    let statuses = manager.zone_states(&live.snapshot());
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].0, example_test());
    assert_eq!(statuses[0].1, ZoneState::AtFiles);
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        310,
    );
    assert!(
        manager.zone_states(&live.snapshot()).is_empty(),
        "the zone went with its status"
    );
    assert!(
        manager.at_files.lock().unwrap().is_empty(),
        "the reason of the start went with the zone"
    );
}

/// A journal with history whose first revision the ledger does not hold, and that no revision
/// marks, is not replayed: the zone serves its files and takes no update.
#[test]
fn a_journal_with_no_first_revision_leaves_the_zone_its_files() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("made while"));
    assert_eq!(stop_of(&live), Some(None));
    assert!(!serves(&live, "a"));
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert!(states[0].2.contains("made while"), "{}", states[0].2);
    // An update that the zone refuses leaves the state.
    assert!(
        manager
            .submit_update(command("u2", add("b", 2)), 290)
            .is_err()
    );
    assert_eq!(manager.zone_states(&live.snapshot()).len(), 1);

    // An update that the zone accepts ends the state, even one that changes nothing: here the
    // journal is gone.
    std::fs::remove_file(journal(&dir)).unwrap();
    let nothing = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04none");
    assert!(matches!(
        manager.submit_update(command("u3", nothing), 300),
        Ok(UpdateDone::Unchanged)
    ));
    assert!(manager.zone_states(&live.snapshot()).is_empty());
}

/// A listed journal that the ledger knows to be short of an answered update stops the zone: the
/// files can lack that update, whatever the listing says.
#[test]
fn a_listed_journal_short_of_the_ledger_stops_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("ends short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(matches!(stop_of(&live), Some(Some(_))));
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing is cut");
}

/// A journal of `example.test` made by hand, with no row in the ledger.
fn hand_made_journal(dir: &tempfile::TempDir) {
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
}

/// An update before the replay onto a journal that held no transaction sets a head. Where the
/// replay then leaves the zone at its files, the head becomes unsettled, so the next update is
/// refused rather than written onto files that lack the update before it.
#[test]
fn a_zone_at_its_files_loses_the_head_of_an_update_before_the_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o1", more), 200)
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "note", note(), 250);
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 260)
            .unwrap();
    });
    assert_eq!(replayed.replayed, [(other_test(), 1)]);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.stopped);
    assert!(replayed.at_files[0].1.contains("made while"));
    let refused = manager.submit_update(command("u2", add("b", 2)), 300);
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
        ),
        "{refused:?}"
    );
}

/// A journal that the ledger does not place is still stopped where the ledger knows a
/// transaction past its end: the files are known to be behind it.
#[test]
fn an_unplaced_journal_short_of_the_ledger_stops_the_zone() {
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("past its end"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A ledger that cannot say whether an unmarked journal was made under the running revision
/// stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_be_read_stops_an_unplaced_journal() {
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
                [],
            )
            .unwrap();
    });
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cannot say whether"),
        "{}",
        replayed.stopped[0].1
    );
}

/// The journal of a listed zone is read and never cut: a torn tail stays, and the zone serves
/// its files. A listed journal of another zone stops the zone.
#[test]
fn a_listed_journal_is_not_cut_and_must_be_its_own() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let path = journal(&dir);
    let mut torn = std::fs::read(&path).unwrap();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(replayed.at_files[0].1.contains("unmarked"));
    assert!(replayed.cut.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), torn, "nothing is cut");
    drop(manager);

    let elsewhere = tempfile::tempdir().unwrap();
    let header = Header {
        zone: other_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(elsewhere.path(), &header).unwrap();
    let other = elsewhere.path().join("other-test").join(FILE);
    std::fs::copy(&other, &path).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("another zone"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A witness past the end of a journal stops its zone, on the listed path and on the path of
/// the ledger alike. The witness is a head of this process, the ledger where it knows a
/// sequence past the end, or a ledger that cannot be read. Five cases. A listed journal with a
/// head past its end. A listed journal whose ledger cannot be read. A journal that the ledger
/// does not place, with a ledger that cannot be read. That journal with a head past its end. A
/// journal lost when the next revision was made, which kept its anchor, and back cut short of
/// what the ledger knows. The reason names "unmarked" on the listed path alone, so each case
/// holds the path too.
#[cfg(debug_assertions)]
#[test]
fn a_witness_past_the_end_stops_a_journal_at_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let place_of = |dir: &tempfile::TempDir, sequence: u64| {
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::zones::DIR),
            &example_test(),
        )
        .unwrap();
        JournalPlace {
            journal: reading.header.id.octets(),
            sequence,
        }
    };
    let stopped_for = |replayed: &Replayed, words: &str| {
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains(words),
            "{}",
            replayed.stopped[0].1
        );
    };

    // Listed, with a head past the end.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let known = place_of(&dir, 5);
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    stopped_for(&replayed, "ends short");
    assert!(replayed.stopped[0].1.contains("unmarked"));
    drop(manager);

    // Listed, with a ledger that cannot be read.
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                [],
            )
            .unwrap();
    });
    stopped_for(&replayed, "cannot say where the journal ends");
    assert!(replayed.stopped[0].1.contains("unmarked"));

    // Not placed by the ledger, and the ledger cannot say where the journal ends.
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                [],
            )
            .unwrap();
    });
    stopped_for(&replayed, "cannot say where the journal ends");
    assert!(!replayed.stopped[0].1.contains("unmarked"));

    // Not placed by the ledger, with a head past the end.
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let known = place_of(&dir, 5);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    stopped_for(&replayed, "past its end");
    assert!(!replayed.stopped[0].1.contains("unmarked"));

    // Lost when the next revision was made, which kept the anchor, and back short of what the
    // ledger knows.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    let path = journal(&dir);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(&manager, "note", note(), 250);
    std::fs::rename(&aside, &path).unwrap();
    drop(manager);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    stopped_for(&replayed, "is lost");
    assert!(!replayed.stopped[0].1.contains("unmarked"));
}

/// A generation checked against its files alone after an update serves the zone from its
/// files. The zone takes no update until the next start, and the states name it at its files,
/// once, in the order of the ids. A generation with the replay then serves the zones replayed.
#[test]
fn a_generation_after_an_update_names_the_zone_at_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live) = serving();
    add_other(&manager);
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .submit_update(command_other("o1", more), 200)
        .unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 201)
        .unwrap();
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    generation_of_files(&manager, "note", note(), 250);
    let states = manager.zone_states(&live.snapshot());
    let ids: Vec<&str> = states.iter().map(|(id, _, _)| id.as_str()).collect();
    assert_eq!(ids, ["example-test", "other-test"]);
    for (_, state, reason) in &states {
        assert_eq!(*state, ZoneState::AtFiles);
        assert!(
            reason.contains("a change of the configuration served"),
            "{reason}"
        );
    }
    // A generation with the replay serves both zones replayed again, at its heads.
    with_records(&manager, "host IN A 192.0.2.80\n");
    let states = manager.zone_states(&live.snapshot());
    assert!(states.is_empty(), "{states:?}");

    // A zone made again over its kept journal: no head and no reason of the start name it,
    // and the revision lists it.
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        300,
    );
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]),
        310,
    );
    let states = manager.zone_states(&live.snapshot());
    let example = states
        .iter()
        .find(|(id, _, _)| *id == example_test())
        .expect("the zone made again is named");
    assert_eq!(example.1, ZoneState::AtFiles);
    assert!(example.2.contains("unmarked"), "{}", example.2);
}

/// A later listing gives its own reason ahead of the reason the start gave a zone at its files.
#[test]
fn a_later_listing_names_its_own_reason() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(replayed.at_files[0].1.contains("made while"));
    with_records(&manager, "host IN A 192.0.2.80\n");
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
}

/// The listing of the revision names the reason of a zone that a rollback put back over an
/// update, ahead of the head of that update: a start does not lift a listing.
#[test]
fn a_listed_zone_is_named_for_its_listing() {
    let (_dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
}

/// A head names a zone at its files only where the update came under an earlier revision
/// than the one of the snapshot: a snapshot older than the update names nothing.
#[test]
fn a_head_names_the_zone_only_under_a_later_revision() {
    let (_dir, manager, live) = serving();
    let first = live.revision();
    generation(&manager, "note", note(), 250);
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    let older = super::super::tests::served_of(&manager, first);
    assert!(manager.zone_states(&older).is_empty());
}

/// A head of an earlier revision is named at its files unless the record of the revision marks
/// the zone at the place of that head as both base and head, and does not list it. Each case
/// changes one part of the record of a checkpoint and the generation after it.
#[test]
fn only_marks_at_the_head_unlisted_leave_an_earlier_head_unnamed() {
    let (_dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .checkpoint(&example_test(), ChangeOrigin::Filesystem, 210)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let snapshot = live.snapshot();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let named = |record: &crate::ConfigGeneration| {
        manager
            .states_of(&snapshot, &[], &marked_at_head(record))
            .into_iter()
            .any(|(id, state, _)| id == example_test() && state == ZoneState::AtFiles)
    };
    fn marks(record: &mut crate::ConfigGeneration) -> &mut crate::generation::ZoneMarks {
        record
            .journals
            .iter_mut()
            .find(|marks| marks.zone == "example-test")
            .unwrap()
    }
    assert!(
        !named(&record),
        "the marks of the checkpoint are at the head"
    );
    // Base and head at one place, another sequence than the head's.
    let mut elsewhere = record.clone();
    let at = marks(&mut elsewhere);
    at.head.sequence += 1;
    at.base = at.head;
    assert!(named(&elsewhere), "marks at another sequence");
    // Base and head at one place, in another journal than the head's.
    let mut other_journal = record.clone();
    let at = marks(&mut other_journal);
    at.head.journal = [0xff; 16];
    at.base = at.head;
    assert!(named(&other_journal), "marks in another journal");
    // The head at the place of the head, and a base before it.
    let mut apart = record.clone();
    marks(&mut apart).base.sequence = 0;
    assert!(named(&apart), "a base before the head");
    // The marks at the head, and the zone listed as unmarked.
    let mut listed = record.clone();
    listed.unmarked.push("example-test".into());
    assert!(named(&listed), "a listed zone");
}

/// A checkpoint of the tick after updates, then generations that change another zone alone:
/// the files of the checkpoint hold every transaction, so the next update is taken, and the
/// states do not name the zone at its files. A later update past the checkpoint, then a
/// generation of its files alone, names it again. Found on a server whose health named a zone
/// at its files that then took the next change of records.
#[test]
fn a_checkpoint_then_another_zones_generation_leaves_the_zone_taking_updates() {
    let (_dir, manager, live) = serving();
    add_other(&manager);
    // Past one transaction the zone is due, so the tick checkpoints it, as on the server.
    manager.set_checkpoint_limits_for_tests(1, u64::MAX);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 201)
        .unwrap();
    let ran = manager.run_one_due_checkpoint(210, std::time::Instant::now(), false);
    assert!(
        matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == example_test()),
        "{ran:?}"
    );
    let other_meta = |on: bool| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/other-test/zone.toml"),
        content: format!("enabled = {on}\n{}", meta("other.test")),
    };
    generation(&manager, "off", other_meta(false), 250);
    generation(&manager, "on", other_meta(true), 260);
    let states = manager.zone_states(&live.snapshot());
    assert!(states.is_empty(), "{states:?}");
    manager
        .submit_update(command("u3", add("c", 3)), 300)
        .unwrap();
    assert!(manager.zone_states(&live.snapshot()).is_empty());
    // Past the checkpoint, a generation of the files alone lacks u3, so it names the zone.
    generation_of_files(&manager, "note", note(), 310);
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(
        states[0].2.contains("a change of the configuration served"),
        "{}",
        states[0].2
    );
}

/// An append whose publish did not return leaves a head `Unsettled`: the zone takes no
/// update in this process, and the states name it.
#[test]
fn an_unsettled_zone_is_named() {
    let (_dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command("u1", add("a", 1)), 200)
    }));
    assert!(first.is_err());
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::Unsettled);
    assert!(states[0].2.contains("did not finish"), "{}", states[0].2);
}

/// A damaged frame that the ledger does not know is reported as damage, and the journal stays
/// as it was.
#[test]
fn damage_the_ledger_does_not_know_is_reported_as_damage() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::zones::DIR);
    let (mut open, reading) = Journal::open_reading(&zones_dir, &example_test()).unwrap();
    let mut second = reading.transactions[0].0.clone();
    second.sequence = 2;
    open.append(&second).unwrap();
    drop(open);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

/// A header cut short is moved aside only where the revision neither marks nor lists the
/// journal. A marked journal cut short stays, and its zone is stopped. A generation made before
/// the replay, as the reconcile makes one, does not list it either.
#[test]
fn a_header_cut_short_is_moved_aside_only_where_nothing_marks_it() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(path.exists(), "a marked journal stays");
    assert_eq!(replayed.stopped.len(), 1);

    let (dir, manager, _live) = serving();
    drop(manager);
    let path = journal(&dir);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (manager, _live, replayed) =
        restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
    assert_eq!(replayed.cut, [example_test()], "{:?}", replayed.stopped);
    assert!(!path.exists());
    assert!(path.with_extension("jnl.torn").exists(), "moved aside");
    manager
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
}

/// A journal behind a link to nothing is not taken as no journal: the zone is stopped for the
/// rest of the process, and the next start reads the journal again.
#[cfg(unix)]
#[test]
fn a_journal_behind_a_link_to_nothing_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let zone_dir = journal(&dir).parent().unwrap().to_path_buf();
    let moved = zone_dir.with_extension("moved");
    std::fs::rename(&zone_dir, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &zone_dir).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("link"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// The same where the zones directory itself is a link to nothing.
#[cfg(unix)]
#[test]
fn a_zones_directory_behind_a_link_to_nothing_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::zones::DIR);
    std::fs::rename(&zones_dir, zones_dir.with_extension("moved")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones_dir).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("link"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// An update whose publish panicked is left at `received` with its transaction on disk. The
/// start recovers it and then replays it, so the change is served and the zone takes the next
/// update.
#[test]
fn the_start_recovers_and_then_replays_an_update() {
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command("u1", add("a", 1)), 200)
    }));
    assert!(first.is_err());
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Activated
    );
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"));
    manager
        .submit_update(command("u2", add("b", 2)), 300)
        .unwrap();
}

/// A whole transaction that does not replay stops the zone, and leaves the journal, its torn
/// tail included, as it was.
#[test]
fn a_transaction_that_does_not_replay_leaves_the_journal_as_it_was() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::zones::DIR);
    let (mut open, reading) = Journal::open_reading(&zones_dir, &example_test()).unwrap();
    let first = &reading.transactions[0].0;
    let mut wrong = first.clone();
    wrong.sequence = 2;
    wrong.serial_before = first.serial_before.plus(7);
    wrong.serial_after = first.serial_after.plus(7);
    open.append(&wrong).unwrap();
    drop(open);
    let path = journal(&dir);
    let mut torn = std::fs::read(&path).unwrap();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty() && replayed.cut.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("serial"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
    assert_eq!(std::fs::read(&path).unwrap(), torn, "the journal as it was");
}

/// A `[[forward]]` added after an update removed its cut is refused, because the check of the
/// generation replays the journal. The next change of `server.toml` still passes. A generation
/// that a build before the replay checked against its files alone leaves such a forward. The
/// start then stops the zone whose replay breaks the check across the files. An unrelated
/// change is then refused too, because the next start reads the stopped zone. Neither journal
/// command takes that zone, because its journal replays. A change that deletes the forward
/// passes, and the zone stays stopped. A records edit of that zone, after which its journal
/// does not replay, is refused.
#[test]
fn a_replay_that_breaks_a_check_across_files_stops_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        super::super::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager.submit_update(command("u1", delete), 200).unwrap();
    let forward = || {
        super::super::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        )
    };
    let error = manager
        .submit(super::super::tests::command("forward", forward()), 260)
        .expect_err("the replayed zone answers the name of the forward");
    assert!(error.to_string().contains("forward"), "{error}");
    let toml = super::super::tests::replace("server.toml", "# a change\n");
    generation(&manager, "server", toml, 270);
    generation_of_files(&manager, "forward-again", forward(), 280);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("across the files"),
        "{}",
        replayed.stopped[0].1
    );
    // An unrelated change is refused too. The zone held stopped is in the set, as the next
    // start reads it, and its replay breaks the check across the files.
    let error = manager
        .submit(
            super::super::tests::command("unrelated", note_at("unrelated")),
            290,
        )
        .expect_err("the next start would refuse the set");
    assert!(error.to_string().contains("forward"), "{error}");
    // The journal replays, so neither journal command takes the zone.
    for refusal in [
        stopped(&dir).decide_cut(&example_test(), None).map(drop),
        stopped(&dir).decide_remake(&example_test()).map(drop),
    ] {
        let error = refusal.expect_err("the start does not stop the zone for its journal");
        assert!(error.to_string().contains("does not stop it"), "{error}");
    }
    // A change that deletes the forward passes, and the zone stays stopped.
    let toml = super::super::tests::replace("server.toml", "# no forward\n");
    generation(&manager, "no-forward", toml, 295);
    assert!(stop_of(&live).flatten().is_some());
    // A records edit of the stopped zone after which its journal does not replay is refused.
    let at_two = delegated.replace("( 1 3600", "( 2 3600");
    let edit = super::super::tests::replace("zones/example-test/records.zone", &at_two);
    let error = manager
        .submit(super::super::tests::command("edit", edit), 300)
        .expect_err("the journal does not replay onto the edit");
    assert!(error.to_string().contains("would stop it"), "{error}");
}

/// A short last frame that nothing knows past is a torn append: the start cuts it, replays the
/// whole transactions, and the zone takes the next update.
#[test]
fn the_start_cuts_a_torn_append() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        whole,
        "cut back to the whole frames"
    );
    assert!(serves(&live, "a"));
    manager
        .submit_update(command("u2", add("b", 2)), 300)
        .unwrap();
}

/// A zone whose journal cannot be replayed is stopped, with the reason: a journal short of a
/// transaction that the ledger knows, and a journal damaged in a whole frame.
#[test]
fn a_journal_that_cannot_be_replayed_stops_the_zone() {
    type Damage = fn(&[u8]) -> Vec<u8>;
    let cases: [(&str, Damage); 2] = [
        ("short of the ledger", |whole| {
            whole[..whole.len() - 5].to_vec()
        }),
        ("damaged", |whole| {
            let mut damaged = whole.to_vec();
            let at = whole.len() - 40;
            damaged[at] ^= 0x01;
            damaged
        }),
    ];
    for (what, damage) in cases {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        let path = journal(&dir);
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, damage(&whole)).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.replayed.is_empty(), "{what}");
        assert_eq!(replayed.stopped.len(), 1, "{what}");
        assert_eq!(replayed.stopped[0].0, example_test(), "{what}");
        let reason = &replayed.stopped[0].1;
        // A journal that ends short of a known pair is lost by the rule of a lost journal.
        let named = if what == "damaged" {
            "damaged"
        } else {
            "does not reach sequence"
        };
        assert!(reason.contains(named), "{what}: {reason}");
        assert!(
            !serves(&live, "a") && !serves(&live, "b"),
            "{what}: the published zone holds neither record"
        );
    }
}

/// A journal that does not hold the marks of the revision stops its zone. Where the revision
/// lists the zone as unmarked, the zone serves its files, and so it does once the
/// journal is missing. A listed journal that is damaged, or whose header is cut short, stops
/// the zone and stays as it is.
#[test]
fn a_journal_against_its_marks_or_listed_is_not_replayed() {
    // Marked at the next generation, then replaced by another journal of the same zone.
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    std::fs::remove_file(&path).unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("not the current journal"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));

    // Listed as unmarked: a journal the ledger knows no first revision of.
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let listed = std::fs::read(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(
        replayed.at_files[0].1.contains("unmarked"),
        "{}",
        replayed.at_files[0].1
    );
    assert!(!serves(&live, "a"));
    assert_eq!(stop_of(&live), Some(None));
    drop(manager);

    // Listed and damaged: the damage stops the zone.
    let mut damaged = listed.clone();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(journal(&dir), &damaged).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);
    drop(manager);

    // Listed, with a header cut short: the journal stays, and the zone is stopped.
    std::fs::write(journal(&dir), b"TADORUJ1").unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.cut.is_empty());
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TADORUJ1");
    drop(manager);

    // Listed as unmarked, and then missing: the zone serves its files.
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(
        replayed.at_files[0].1.contains("missing"),
        "{}",
        replayed.at_files[0].1
    );
    assert_eq!(stop_of(&live), Some(None));
}

/// A head of this process is a witness of where the journal ends, as the ledger is: a head past
/// the end of the journal stops the zone. The zone takes no head from the replay, so its head
/// is never moved back, and a head `At` becomes `Unsettled` at its place, so the next update is
/// refused.
#[test]
fn a_head_past_the_end_of_the_journal_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    drop(manager);
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::zones::DIR),
        &example_test(),
    )
    .unwrap();
    let place = JournalPlace {
        journal: reading.header.id.octets(),
        sequence: 5,
    };
    let heads = [
        Head::Unsettled { known: place },
        Head::At {
            place,
            history: [0; 32],
            revision: 1,
            header_base: 0,
        },
    ];
    for head in heads {
        let (manager, live, replayed) =
            restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
        assert_eq!(replayed.stopped.len(), 1, "{head:?}");
        assert!(
            replayed.stopped[0].1.contains("does not reach sequence"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
        assert!(
            matches!(
                manager.head(&example_test()),
                Some(Head::Unsettled { known }) if known == place
            ),
            "{head:?}"
        );
    }
}

/// A hand edit that moves the serial to where the journal ended does not make the file hold
/// the journal. For a marked zone, the journal no longer replays onto the edited file, so the
/// generation is refused. After such an edit checked against its files alone, and for a zone
/// listed as unmarked, the next update is refused.
#[test]
fn a_hand_edit_at_the_serial_of_the_journal_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let edit = || super::super::tests::replace("zones/example-test/records.zone", &at_two);
        if marked {
            generation(&manager, "note", note(), 250);
            let error = manager
                .submit(super::super::tests::command("edit", edit()), 300)
                .expect_err("the journal does not replay onto the edit");
            assert!(error.to_string().contains("would stop it"), "{error}");
            // An earlier build checked the edit against its files alone, and the marks moved.
            generation_of_files(&manager, "edit-of-the-files", edit(), 310);
        } else {
            generation(&manager, "edit", edit(), 300);
        }
        let error = manager
            .submit_update(command("u2", add("b", 2)), 400)
            .expect_err("the file does not hold the journal");
        assert!(
            matches!(error, UpdateFailed::Failed { .. }),
            "{marked}: {error}"
        );
        assert_eq!(transactions(&dir), [(1, 1, 2)], "{marked}");
    }
}

/// After a generation checked against its files alone, the zone served lacks the journal. So
/// an update that would change nothing there and a prerequisite that would fail there are
/// refused, not answered.
#[test]
fn nothing_is_decided_against_a_zone_that_lacks_its_journal() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation_of_files(&manager, "note", note(), 250);
    // Delete the A set at a.example.test: class ANY, type A, no data.
    let delete = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01a");
    // The prerequisite "a.example.test has an A set": class ANY, type A, no data.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes
        .extend_from_slice(b"\x01a\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00");
    let condition = Update::parse(&bytes).unwrap().into_owned();
    for (name, update) in [("delete", delete), ("condition", condition)] {
        let error = manager
            .submit_update(command(name, update), 300)
            .expect_err("the zone lacks its journal");
        assert!(
            matches!(error, UpdateFailed::Failed { .. }),
            "{name}: {error}"
        );
        let row = manager.control.get(&id(name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{name}");
    }
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// A journal that the marks name at its header, written to by an update and then missing after
/// a restart, is lost: the marks name it, whatever the ledger holds.
#[test]
fn a_missing_journal_written_after_its_marks_is_lost() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.journals[0].head.sequence, 0, "marked at its header");
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the marks name the journal");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(!journal(&dir).exists());
    // The start reads the highest sequence of the journal, which has no row of its own, and
    // so reads it as lost too.
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{:?}",
        replayed.stopped
    );
}

/// After a restart with no generation since the journal was written, no revision marks it,
/// and the file holds none of its transactions, so the zone served lacks them.
#[test]
fn a_journal_no_revision_marks_is_not_held_by_the_file() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the file lacks transaction 1");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// A zone listed as unmarked is refused even where its journal holds no transaction, because
/// the list says nothing binds the journal to the files until a task clears the entry.
#[test]
fn a_listed_zone_is_refused_whatever_its_journal_holds() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 160);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("the zone is listed");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(transactions(&dir).is_empty());
}

/// A running record that does not decode is a failure that wrote nothing, and the row says
/// `failed`.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_decode_is_a_failure() {
    let (_dir, manager, _live) = serving();
    manager
        .control
        .stage_again_for_tests(&id("add-zone"), b"not a generation");
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("the record does not decode");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// Before the start publishes, an update is a failure of the server, not NOTAUTH.
#[test]
fn an_update_before_the_first_publish_is_a_failure() {
    let (_dir, manager) = crate::command::tests::manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("nothing is published");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A refusal of the set alone: a DNAME link before a chain of aliases counts with them, which
/// one zone does not see. The update that makes the chain one link too long is REFUSED and
/// writes nothing.
#[test]
fn a_refusal_of_the_set_alone_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live) = serving();
    let mut records = format!("{ZONE_RECORDS}a IN DNAME t.example.test.\nx.t IN CNAME c1\n");
    for n in 1..7 {
        records.push_str(&format!("c{n} IN CNAME c{}\n", n + 1));
    }
    generation(
        &manager,
        "chain",
        super::super::tests::replace("zones/example-test/records.zone", &records),
        150,
    );
    let before = live.load().zones.clone();
    // c7.example.test CNAME c8.example.test.
    let mut rest = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
    rest.extend_from_slice(b"\x02c8\x07example\x04test\x00");
    let error = manager
        .submit_update(command("u1", update(&rest, b"\x02c7")), 200)
        .expect_err("nine links");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(
        Arc::ptr_eq(&before, &live.load().zones),
        "nothing was published"
    );
    assert!(!journal(&dir).exists(), "nothing was written");
}

/// An update that deletes the cut under a `[[forward]]` is refused by the check across the
/// files, as a generation would be, and writes nothing.
#[test]
fn an_update_that_breaks_a_check_across_files_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        super::super::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    generation(
        &manager,
        "forward",
        super::super::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        160,
    );
    // Delete the NS set at iot.example.test: class ANY, type NS, no data.
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    let error = manager
        .submit_update(command("u1", delete), 200)
        .expect_err("the forward would land in the zone");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(!journal(&dir).exists(), "nothing was written");
}

/// `submit` refuses an update before it spends a revision, alone or in a batch.
#[test]
fn submit_refuses_an_update_and_records_nothing() {
    let (_dir, manager, _live) = serving();
    for (name, payload) in [
        ("alone", command("x", add("a", 1)).payload),
        (
            "batched",
            Payload::Batch(vec![command("x", add("a", 1)).payload]),
        ),
    ] {
        let error = manager
            .submit(super::super::tests::command(name, payload), 200)
            .expect_err("an update is not a change of the configuration");
        assert!(
            matches!(error, super::super::CommandError::Invalid(_)),
            "{error}"
        );
        assert!(manager.control.get(&id(name)).unwrap().is_none());
    }
    assert_eq!(manager.generations.current().unwrap(), Some(1));
}

/// An update publishes through the zones hook, never the hook of a generation.
#[test]
fn an_update_runs_the_zones_hook_alone() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let commits = Arc::new(AtomicUsize::new(0));
    let zone_commits = Arc::new(AtomicUsize::new(0));
    let manager = {
        let commits = Arc::clone(&commits);
        let zone_commits = Arc::clone(&zone_commits);
        manager
            .with_live(Arc::clone(&live))
            .with_commit(Box::new(move |_: &crate::Snapshot| {
                commits.fetch_add(1, Ordering::SeqCst);
            }))
            .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
                zone_commits.fetch_add(1, Ordering::SeqCst);
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    assert_eq!(commits.load(Ordering::SeqCst), 1, "the generation hook ran");
    assert_eq!(zone_commits.load(Ordering::SeqCst), 1);
}

/// Two commands of one update get two ids of 128 random bits each, so their digests in the
/// journal differ too. Each names the zone as its origin.
#[test]
fn two_commands_of_one_update_get_two_ids() {
    let one = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
    let two = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
    assert_ne!(one.id, two.id);
    assert_ne!(command_digest(&one.id), command_digest(&two.id));
    for command in [&one, &two] {
        let hex = command.id.as_str().strip_prefix("update:");
        let hex = hex.expect("the prefix of an update");
        assert_eq!(hex.len(), 32, "{}", command.id);
        assert!(hex.bytes().all(|octet| octet.is_ascii_hexdigit()), "{hex}");
        assert_eq!(command.origin, origin());
        assert_eq!(command.revision, None);
    }
}

/// The same add sent twice applies once and answers the second as unchanged, because each is
/// its own command. The control: one command sent twice is answered as a repeat.
#[test]
fn the_same_add_sent_twice_applies_once_and_is_never_repeated() {
    let (_dir, manager, _live) = serving();
    let first = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
    let outcome = manager.submit_update(first.clone(), 200);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let second = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
    let outcome = manager.submit_update(second, 210);
    assert_eq!(outcome.unwrap(), UpdateDone::Unchanged);
    let outcome = manager.submit_update(first, 220);
    assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
}

/// The policy is read again under the lock of the applier, on the zone served then. A
/// generation changes the rules of `example.test` before the update reaches the applier, as a
/// generation that runs while the update waits in the queue does. A rule that still covers the
/// update lets it pass. A rule narrowed to another name, and a policy removed, refuse it with
/// REFUSED, its row records that refusal, and no journal is made.
#[test]
fn a_rule_removed_while_an_update_waits_refuses_it() {
    let plain =
        "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let rule = |names: &str| {
        format!(
            "{plain}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [{names}]\n\
             types = [\"A\"]\n"
        )
    };
    for (case, zone_toml, applies) in [
        ("kept", rule("\"*.example.test\""), true),
        ("narrowed", rule("\"b.example.test\""), false),
        ("removed", plain.to_string(), false),
    ] {
        let (dir, manager, _live) = serving();
        let edit = super::super::tests::replace("zones/example-test/zone.toml", &zone_toml);
        generation(&manager, "rules", edit, 150);
        let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
        if applies {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}");
            continue;
        }
        let error = outcome.expect_err(case);
        assert!(
            matches!(&error, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                if reason.contains("update policy")),
            "{case}: {error}"
        );
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{case}");
        let problem = row.problem.unwrap_or_default();
        assert!(problem.starts_with("rcode 5: "), "{case}: {problem}");
        assert!(!journal(&dir).exists(), "{case}");
    }
}

/// The policy reads the zone served under the lock, so a deletion of a name is held to the
/// types that the name holds then. The rule of 192.0.2.1 covers type A below `example.test`,
/// and a rule of 192.0.2.2 covers TXT. Once 192.0.2.2 adds `n TXT`, a deletion of every set at
/// `n` from 192.0.2.1 is refused. The control: the same deletion before the TXT add applies.
#[test]
fn a_deletion_of_a_name_reads_the_types_it_holds_under_the_lock() {
    let rules = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                 [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"*.example.test\"]\n\
                 types = [\"A\"]\n\
                 [[update.allow]]\nfrom = [\"192.0.2.2\"]\nnames = [\"*.example.test\"]\n\
                 types = [\"TXT\"]\n";
    let txt = update(
        &[0, 16, 0, 1, 0, 0, 1, 0x2c, 0, 4, 3, b'a', b'b', b'c'],
        b"\x01n",
    );
    let delete = update(&[0, 255, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01n");
    for txt_first in [true, false] {
        let (_dir, manager, _live) = serving();
        let edit = super::super::tests::replace("zones/example-test/zone.toml", rules);
        generation(&manager, "rules", edit, 150);
        let outcome = manager.submit_update(command("a1", add("n", 1)), 200);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        if txt_first {
            let second = std::net::IpAddr::from([192, 0, 2, 2]);
            let txt = sent_by(command("t1", txt.clone()), second, Transport::Tcp);
            assert_eq!(
                manager.submit_update(txt, 210).unwrap(),
                UpdateDone::Applied
            );
        }
        let outcome = manager.submit_update(command("d1", delete.clone()), 220);
        match txt_first {
            true => {
                let error = outcome.expect_err("the name holds a TXT set");
                assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
            }
            false => assert_eq!(outcome.unwrap(), UpdateDone::Applied),
        }
    }
}

/// The finish of what an earlier writer left runs before the policy skips the remake. A remake
/// of the command line stops after step 3, so `updates.jnl.new` holds the recorded remake and
/// the file of the zone is missing. An update from a sender that no rule names finishes it,
/// and is refused.
#[cfg(debug_assertions)]
#[test]
fn a_refused_update_still_finishes_what_an_earlier_writer_left() {
    let (dir, first) = marked();
    stopped(&dir)
        .control
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    let decided = remake_lost(&dir, "remake-1", 3);
    assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    assert!(new.exists() && !journal(&dir).exists());
    let (manager, _live, _replayed) = restarted(&dir);
    let refused = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
    let error = manager
        .submit_update(refused, 600)
        .expect_err("no rule names it");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(
        journal(&dir).exists() && !new.exists(),
        "the remake is finished"
    );
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (header, _) = Header::read(&bytes).unwrap();
    let row = manager.control.journal(header.id.octets()).unwrap();
    assert!(row.is_some_and(|row| row.remake && row.in_place));
}

/// The transport is read again under the lock too. The rule of `example.test` takes no UDP, so
/// an update over UDP is refused, and one over DNS over HTTPS, on HTTP/2 or HTTP/3, is refused
/// whatever the rules say. Once a generation sets `udp = true`, the same update over UDP
/// applies, and over either version of DoH it is still refused. Break: the check that reads
/// `== Transport::Https`, and the update over HTTP/3 applies.
#[test]
fn udp_without_its_rule_is_refused_under_the_lock() {
    let (_dir, manager, _live) = serving();
    let over = |name, transport| sent_by(command(name, add("a", 1)), sender(), transport);
    let refused = |outcome: Result<UpdateDone, UpdateFailed>| {
        matches!(
            outcome,
            Err(UpdateFailed::Refused {
                rcode: Rcode::REFUSED,
                ..
            })
        )
    };
    assert!(refused(
        manager.submit_update(over("u1", Transport::Udp), 200)
    ));
    assert!(refused(
        manager.submit_update(over("h1", Transport::Https), 200)
    ));
    let udp = format!("{ZONE_META}udp = true\n");
    let edit = super::super::tests::replace("zones/example-test/zone.toml", &udp);
    generation(&manager, "udp", edit, 250);
    let outcome = manager.submit_update(over("u2", Transport::Udp), 300);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(refused(
        manager.submit_update(over("h2", Transport::Https), 300)
    ));
    assert!(refused(
        manager.submit_update(over("h3", Transport::Http3), 300)
    ));
}

/// The policy comes before the stop, as on the query path. In a zone that the start stopped, an
/// update that the policy refuses answers REFUSED, and one that it lets in answers SERVFAIL
/// with the stop.
#[test]
fn the_policy_refuses_before_the_stop() {
    let dir = damaged_journal();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let stranger = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
    let error = manager
        .submit_update(stranger, 300)
        .expect_err("no rule names it");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    let error = manager
        .submit_update(command("s2", add("c", 3)), 300)
        .expect_err("a stopped zone");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("stopped")),
        "{error}"
    );
}

/// The transport tells a reused id apart, and the sender does not. The derived ids of one
/// update from two senders, or over two transports, differ, because `hash_payload` reads both.
/// The row keeps no sender, not even in its digest, so an id reused over another transport is
/// another change, and one reused by another sender over the same transport is answered as the
/// repeat it reads as. An update id is random and made by the server, so no sender reuses one.
#[test]
fn a_reused_id_is_told_apart_by_its_transport_not_its_sender() {
    let base = command("x", add("a", 1));
    let derived = |command: &Command| super::super::command_id("api", &command.payload, 3);
    let other = sent_by(base.clone(), stranger(), Transport::Tcp);
    let tls = sent_by(base.clone(), sender(), Transport::Tls);
    assert_ne!(derived(&base), derived(&other));
    assert_ne!(derived(&base), derived(&tls));
    let (_dir, manager, _live) = serving();
    assert_eq!(
        manager.submit_update(base, 200).unwrap(),
        UpdateDone::Applied
    );
    let error = manager.submit_update(tls, 210).expect_err("another change");
    assert!(error.to_string().contains("another change"), "{error}");
    let outcome = manager.submit_update(other, 220);
    assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
    let row = manager.control.get(&id("x")).unwrap().unwrap();
    let address = stranger().to_string();
    assert!(!row.summary.contains(&address) && !row.summary.contains("192.0.2.1"));
}

/// Abort each insert into `table` of the ledger of `manager`, as a fault of the ledger.
#[cfg(debug_assertions)]
fn refuse_inserts(manager: &ConfigManager, table: &str) {
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "CREATE TRIGGER no_{table} BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT, 'no {table}'); END;"
        ))
        .unwrap();
}

/// An update whose outcome the ledger does not take is applied, served and answered NOERROR,
/// because the ledger takes its place alone, as the highest sequence of the journal. Once the
/// ledger takes rows again, a second update of the zone applies at the next place, and the next
/// start finishes both rows with their places.
#[cfg(debug_assertions)]
#[test]
fn an_update_whose_outcome_the_ledger_refuses_is_witnessed_by_its_place() {
    let (dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(serves(&live, "a"));
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the update set a head");
    };
    let highest = manager.control.highest_sequence(place.journal).unwrap();
    assert_eq!(highest, Some(place.sequence));
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    let outcome = manager.submit_update(command("u2", add("b", 2)), 210);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let next = JournalPlace {
        journal: place.journal,
        sequence: place.sequence + 1,
    };
    assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [next]);
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    for name in ["u1", "u2"] {
        let row = manager.control.get(&id(name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated, "{name}");
    }
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
    assert!(serves(&live, "a") && serves(&live, "b"));
}

/// The witness keeps an answered update from a cut as a torn append. The ledger takes the place
/// of the update alone, and then the frame of the update ends short on the disk, as a power cut
/// can leave it. The next start stops the zone, because the journal is lost, rather than cut
/// the frame and serve the files.
#[cfg(debug_assertions)]
#[test]
fn a_short_frame_of_a_witnessed_update_stops_the_zone() {
    let (dir, manager, _live) = serving();
    refuse_inserts(&manager, "journal_places");
    let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..bytes.len() - 10]).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("lost"),
        "{:?}",
        replayed.stopped
    );
    assert!(!serves(&live, "a"));
}

/// An update whose outcome and witness the ledger both refuse answers SERVFAIL, though it is on
/// the disk and served: nothing records that an answer depended on it.
#[cfg(debug_assertions)]
#[test]
fn an_update_with_no_witness_answers_servfail() {
    let (_dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    refuse_inserts(&manager, "journal_highest");
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("no witness");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(serves(&live, "a"));
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
}

/// An update is asked whether it is still wanted under the lock of the applier, before
/// anything is read or made for it. The journal of `example.test` is missing and not lost, so
/// the next update would make it again. Each ask holds that the lock is held then. An
/// update that nobody wants at the first ask leaves no journal made again, no row and no
/// transaction. The control: a wanted update makes the journal again and applies.
#[test]
fn an_update_is_asked_under_the_lock_before_anything_is_made() {
    for wanted in [false, true] {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, _live, _replayed) = restarted(&dir);
        let asked = || {
            assert!(manager.applying.try_lock().is_err(), "asked under the lock");
            wanted
        };
        let outcome = manager.submit_update_while(command("u1", add("a", 1)), 300, &asked, &|| 300);
        if wanted {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            assert!(journal(&dir).exists(), "made again");
        } else {
            assert!(
                matches!(outcome, Err(UpdateFailed::Abandoned)),
                "{outcome:?}"
            );
            assert!(!journal(&dir).exists(), "no journal made again");
            assert!(manager.control.get(&id("u1")).unwrap().is_none());
        }
    }
}

/// The second point where an update is decided is just before its row. A `wanted` that says
/// yes once the lock is held and no before the row leaves no row and no journal.
#[test]
fn an_update_that_nobody_waits_for_before_its_row_writes_nothing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (dir, manager, _live) = serving();
    let asked = AtomicUsize::new(0);
    let wanted = || {
        assert!(manager.applying.try_lock().is_err(), "asked under the lock");
        asked.fetch_add(1, Ordering::SeqCst) == 0
    };
    let outcome = manager.submit_update_while(command("u1", add("a", 1)), 200, &wanted, &|| 200);
    assert!(
        matches!(outcome, Err(UpdateFailed::Abandoned)),
        "{outcome:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    assert!(manager.control.get(&id("u1")).unwrap().is_none());
    assert!(!journal(&dir).exists());
}

/// An update that nobody waits for once it holds the lock of the applier writes nothing: no
/// row and no journal. The control: one that is still wanted applies.
#[test]
fn an_update_that_nobody_waits_for_under_the_lock_writes_nothing() {
    let (dir, manager, _live) = serving();
    let outcome = manager.submit_update_while(command("u1", add("a", 1)), 200, &|| false, &|| 200);
    assert!(
        matches!(outcome, Err(UpdateFailed::Abandoned)),
        "{outcome:?}"
    );
    assert!(manager.control.get(&id("u1")).unwrap().is_none());
    assert!(!journal(&dir).exists());
    let outcome = manager.submit_update_while(command("u2", add("a", 1)), 210, &|| true, &|| 210);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// An identifier names one change: reused for another zone, it is refused.
#[test]
fn a_reused_identifier_for_another_zone_is_refused() {
    let (_dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let other = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            update: add("a", 1),
            sender: sender(),
            transport: Transport::Tcp,
        },
        ..command("u1", add("a", 1))
    };
    let error = manager
        .submit_update(other, 210)
        .expect_err("another change");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
}

/// Two different updates of one zone get two identifiers, keyed or not, and one update
/// gets one.
#[test]
fn two_updates_get_two_identifiers() {
    let one = command("x", add("a", 1)).payload;
    let two = command("x", add("b", 2)).payload;
    assert_ne!(
        super::super::command_id("api", &one, 3),
        super::super::command_id("api", &two, 3)
    );
    assert_ne!(
        super::super::command_id_for_key("api", "key", &one),
        super::super::command_id_for_key("api", "key", &two)
    );
    assert_eq!(
        super::super::command_id("api", &one, 3),
        super::super::command_id("api", &command("y", add("a", 1)).payload, 3)
    );
}

/// A clock before 1970 is a failure of the server, and writes nothing.
#[test]
fn a_clock_before_1970_is_refused() {
    let (dir, manager, _live) = serving();
    let error = manager
        .submit_update(command("u1", add("a", 1)), -5)
        .expect_err("the clock is wrong");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(!journal(&dir).exists());
}

/// A zones hook that panics leaves the transaction on disk and the query path on the zones
/// before it, so the zone takes no further update in this process.
#[test]
fn a_publish_that_did_not_return_stops_the_zone() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let panicked = Arc::new(AtomicBool::new(false));
    let manager = {
        let panicked = Arc::clone(&panicked);
        manager
            .with_live(Arc::clone(&live))
            .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
                if !panicked.swap(true, Ordering::SeqCst) {
                    panic!("a zones hook that fails once");
                }
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command("u1", add("a", 1)), 200)
    }));
    assert!(first.is_err(), "the hook panicked");
    assert!(!holds_new_named(&live, "a.example.test"));
    let error = manager
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("the zone is unsettled");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("did not settle")),
        "{error}"
    );
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
}

fn holds_new_named(live: &Live, text: &str) -> bool {
    let name = dns_proto::Name::from_text(text).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// A journal whose last frame is replaced by another valid frame at the same sequence is
/// another journal: the checksum of the head differs, and the update is refused as lost.
#[test]
fn a_frame_replaced_at_the_same_sequence_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut replaced = bytes[..length].to_vec();
    let mut other = reading.transactions[0].0.clone();
    other.time += 1;
    other.write(&mut replaced).unwrap();
    std::fs::write(journal(&dir), &replaced).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another frame at sequence 1");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(transactions(&dir).len(), 1);
}

/// A header with the id and the base that the marks name, but another base checksum, is
/// another journal.
#[test]
fn a_header_with_another_base_checksum_is_refused() {
    let (dir, manager, _live) = serving();
    let header = |checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: zone::journal::JournalId::new([4; 16]),
        base: 0,
        base_checksum: checksum,
        replacement: None,
    };
    Journal::create(
        &dir.path().join("state").join(crate::zones::DIR),
        &header([1; 32]),
    )
    .unwrap();
    generation(&manager, "note", note(), 150);
    let mut bytes = Vec::new();
    header([2; 32]).write(&mut bytes);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let error = manager
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("another base checksum");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(transactions(&dir).is_empty());
}

/// A journal that a revision marks at its header alone, with nothing known past it, is not
/// lost when it is missing, so the next update makes it again as a remake.
#[test]
fn a_missing_empty_journal_that_the_marks_name_is_remade() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    std::fs::remove_file(journal(&dir)).unwrap();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::zones::DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake {
            from: Some(header.id)
        })
    );
}

/// The head of a zone says nothing once a generation deleted the zone and made it again: the
/// zone made again takes its first update in this process as after a restart.
#[test]
fn a_zone_made_again_is_not_held_by_the_head_of_the_zone_before() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    generation(
        &manager,
        "delete-zone",
        Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
        250,
    );
    std::fs::remove_file(journal(&dir)).unwrap();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "make-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        260,
    );
    assert_eq!(
        manager
            .submit_update(command("u2", add("b", 2)), 300)
            .unwrap(),
        UpdateDone::Applied
    );
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// Whether the update was refused, because the zone `example-test` is stopped for a reason
/// with `words`. The check of the generation before the update stops such a zone, as the start
/// does. After a generation checked against its files alone, `bound` refuses the update
/// instead, as lost.
fn refused_and_stopped(
    manager: &ConfigManager,
    error: &UpdateFailed,
    files_alone: bool,
    words: &str,
) -> bool {
    let UpdateFailed::Failed { reason } = error else {
        return false;
    };
    if files_alone {
        return reason.contains("lost");
    }
    let states = manager.zone_states(&manager.live().unwrap().snapshot());
    reason.contains("is stopped")
        && reason.contains(words)
        && states.iter().any(|(id, state, why)| {
            *id == example_test() && *state == ZoneState::Stopped && why.contains(words)
        })
}

/// The generation `note`, with the replay or checked against its files alone.
fn note_of(manager: &ConfigManager, files_alone: bool) {
    match files_alone {
        true => generation_of_files(manager, "note", note(), 250),
        false => generation(manager, "note", note(), 250),
    }
}

/// A journal lost and then followed by a generation that does not mark it is still lost in
/// this process, which wrote it: the head goes only with the zone.
#[test]
fn a_journal_lost_before_an_unrelated_generation_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        note_of(&manager, files_alone);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("this process wrote the journal");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
            "{error}"
        );
        assert!(!journal(&dir).exists(), "no journal was made");
    }
}

/// A valid frame replaced before the last one, with the last one kept, changes the digest of
/// the whole journal, so the next update is refused as lost.
#[test]
fn an_earlier_frame_replaced_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut replaced = bytes[..length].to_vec();
    let mut first = reading.transactions[0].0.clone();
    first.time += 1;
    first.write(&mut replaced).unwrap();
    let kept = reading.transactions[1].1;
    let rewritten = reading.transactions[1].0.write(&mut replaced).unwrap();
    assert_eq!(rewritten, kept, "the last frame is the same");
    std::fs::write(journal(&dir), &replaced).unwrap();
    let error = manager
        .submit_update(command("u3", add("c", 3)), 300)
        .expect_err("frame 1 is another frame");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 2);
}

/// A header whose base checksum changed under the first frame is another journal. Both the
/// head of the marks and the digest of the head of this process refuse it, so this test holds
/// the two together. `a_journal_cut_below_the_head_of_its_marks_is_refused` holds the marks
/// alone.
#[test]
fn a_journal_that_lost_the_mark_of_its_revision_is_refused() {
    let (dir, manager, _live) = serving();
    let header = |checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: zone::journal::JournalId::new([5; 16]),
        base: 0,
        base_checksum: checksum,
        replacement: None,
    };
    Journal::create(
        &dir.path().join("state").join(crate::zones::DIR),
        &header([1; 32]),
    )
    .unwrap();
    generation(&manager, "note", note(), 150);
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut rewritten = Vec::new();
    header([2; 32]).write(&mut rewritten);
    rewritten.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(&dir), &rewritten).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the mark of the revision is gone");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 1);
}

/// A journal cut back below the head of the marks of the live revision, where the ledger holds
/// no place of the transaction cut and this process wrote none, is lost: only the marks know.
#[test]
fn a_journal_cut_below_the_head_of_its_marks_is_refused() {
    // A journal whose places the ledger never got: the outcome of its update was not written, a
    // generation marked the journal, and the journal was cut before a start could recover the
    // place. It is copied from another server here only to get such a journal, so the revision
    // it was made under is recorded by hand.
    let (elsewhere, other, _other_live) = serving();
    other
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let bytes = std::fs::read(journal(&elsewhere)).unwrap();
    let (dir, manager, _live) = serving();
    std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (header, _) = Header::read(&bytes).unwrap();
    let served = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], served)
        .unwrap();
    manager.control.record_in_place(header.id.octets()).unwrap();
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(
        (
            record.journals[0].base.sequence,
            record.journals[0].head.sequence
        ),
        (0, 1)
    );
    let (_, length) = Header::read(&bytes).unwrap();
    std::fs::write(journal(&dir), &bytes[..length]).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the marks name transaction 1");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(transactions(&dir).is_empty());
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A head of an earlier revision still binds the journal it wrote: a journal replaced by an
/// empty one with another id after a generation is lost.
#[test]
fn a_journal_replaced_after_a_generation_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        note_of(&manager, files_alone);
        let other = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        other.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("this process wrote another journal");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
    }
}

/// The digest of the head covers the whole header: a header rewritten with a cut it did not
/// have, every frame kept, is another journal.
#[test]
fn a_header_rewritten_with_a_cut_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    header.replacement = Some(zone::journal::Replacement::Cut {
        at: 0,
        from: zone::journal::JournalId::new([6; 16]),
    });
    let mut rewritten = Vec::new();
    header.write(&mut rewritten);
    rewritten.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(&dir), &rewritten).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another header");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 1);
}

/// A generation whose commit hook panics leaves the snapshot before it served, so the heads of
/// its zones stay: a journal of a zone still served, missing afterwards, is lost.
#[test]
fn a_generation_whose_commit_panics_keeps_the_heads() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let armed = Arc::new(AtomicBool::new(false));
    let manager = {
        let armed = Arc::clone(&armed);
        manager
            .with_live(Arc::clone(&live))
            .with_commit(Box::new(move |_: &crate::Snapshot| {
                if armed.swap(false, Ordering::SeqCst) {
                    panic!("a commit hook that fails once");
                }
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    armed.store(true, Ordering::SeqCst);
    let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            super::super::tests::command(
                "delete-zone",
                Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
            ),
            250,
        )
    }));
    assert!(deleted.is_err(), "the commit hook panicked");
    assert_eq!(live.revision(), 1, "the snapshot before is still served");
    std::fs::remove_file(journal(&dir)).unwrap();
    let error = manager
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the zone served lacks its journal");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(!journal(&dir).exists(), "no journal was made");
}

/// A journal with the head's id, cut to a header whose base is the head's place and whose base
/// checksum is the frame's, is not the journal this process wrote: the digest of its history
/// differs. The ledger keeps base 0 for the journal, so the file does not hold its floor, and
/// the generation keeps the anchor.
#[test]
fn a_journal_cut_to_the_place_of_the_head_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let mut header = reading.header.clone();
        header.base = 1;
        header.base_checksum = reading.transactions[0].1;
        let mut cut = Vec::new();
        header.write(&mut cut);
        std::fs::write(journal(&dir), &cut).unwrap();
        note_of(&manager, files_alone);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(
            (
                record.journals[0].base.sequence,
                record.journals[0].head.sequence
            ),
            (0, 0),
            "marked at its anchor"
        );
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another history");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "does not hold the marks"),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }
}

/// A journal of zone `example-test` under `dir` with one transaction that names `command`.
fn journal_naming(dir: &tempfile::TempDir, command: &str) -> JournalPlace {
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let mut journal = Journal::create(&zones, &header).unwrap();
    journal
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id(command)),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    JournalPlace {
        journal: header.id.octets(),
        sequence: 1,
    }
}

/// Take away the zones of `command`, as a command recorded before migration 5 has none.
#[cfg(debug_assertions)]
fn forget_zones(manager: &ConfigManager, command: &str) {
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "DELETE FROM command_zones WHERE command = '{command}'"
        ))
        .unwrap();
}

fn origin() -> tadoru_core::ChangeOrigin {
    ChangeOrigin::DynamicUpdate {
        zone: "example-test".into(),
    }
}

/// An append whose write fails and one whose sync fails each say which failed, and each
/// leaves the zone unsettled with SERVFAIL, as before.
#[test]
fn an_append_names_its_write_or_its_sync() {
    for (hook, words) in [
        (
            &crate::journal::FAIL_NEXT_APPEND,
            "could not write a transaction",
        ),
        (
            &crate::journal::FAIL_NEXT_SYNC,
            "could not sync a transaction",
        ),
    ] {
        let (_dir, manager, _live) = serving();
        hook.with(|fail| fail.set(true));
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the append fails");
        assert!(
            matches!(&error, UpdateFailed::Unsettled { reason } if reason.contains(words)),
            "{words}: {error}"
        );
        assert_eq!(error.rcode(), Rcode::SERVFAIL);
    }
}

/// An append at a place that is not the next of its journal is refused, and writes nothing.
/// A write and a sync that fail name their stage by its type.
#[test]
fn an_append_names_its_place_and_its_stage() {
    let (dir, manager, live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 100)
        .unwrap();
    let revision = live.snapshot().revision;
    let open =
        || match manager.bound_reading(&example_test(), revision, &std::cell::Cell::new(false)) {
            Ok(Bound::Journal(open)) => open,
            Ok(Bound::None) => panic!("no journal"),
            Err(error) => panic!("{error}"),
        };
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let change = zone::Change::default();
    let mut journal_of = open();
    let at = journal_of.place();
    let next = JournalPlace {
        sequence: at.sequence + 1,
        ..at
    };
    for wrong in [
        JournalPlace {
            sequence: at.sequence + 2,
            ..at
        },
        at,
        JournalPlace {
            journal: [0x44; 16],
            ..next
        },
    ] {
        assert!(matches!(
            journal_of.append_change_at(
                wrong,
                [0; 16],
                (Serial::new(1), Serial::new(2)),
                100,
                &change
            ),
            Err(Append::Refused(_))
        ));
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }
    for (hook, stage) in [
        (&crate::journal::FAIL_NEXT_APPEND, AppendStage::Write),
        (&crate::journal::FAIL_NEXT_SYNC, AppendStage::Sync),
    ] {
        let mut journal_of = open();
        hook.with(|fail| fail.set(true));
        assert!(matches!(
            journal_of.append_change_at(
                next,
                [0; 16],
                (Serial::new(1), Serial::new(2)),
                100,
                &change
            ),
            Err(Append::Io { stage: failed, .. }) if failed == stage
        ));
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }
}

/// An update whose transaction the last run appended and whose outcome it never wrote is
/// finished `activated` with its place by the recovery, not discarded.
#[test]
fn a_command_in_the_journal_is_finished_by_the_recovery() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let place = journal_naming(&dir, "u1");
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert!(recovered.discarded.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
    assert_eq!(
        manager.control.highest_sequence(place.journal).unwrap(),
        Some(1)
    );
}

/// An update not in any journal is discarded, with a reason that names the journal. A change
/// of the configuration left at `received` keeps the reason of staging.
#[test]
fn a_command_not_in_the_journal_is_discarded() {
    let (dir, manager) = crate::command::tests::manager();
    journal_naming(&dir, "someone-else");
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    manager
        .control
        .record(&id("c1"), &origin(), "a change", 110)
        .unwrap();
    let recovered = manager.recover(200).unwrap();
    assert!(recovered.journaled.is_empty());
    assert_eq!(recovered.discarded.len(), 2);
    let update = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(update.state, CommandState::Failed);
    assert!(update.problem.unwrap().contains("journal"));
    let change = manager.control.get(&id("c1")).unwrap().unwrap();
    assert!(change.problem.unwrap().contains("staged"));
}

/// A place that another command holds cannot be given to a second one: the command is written
/// off with the reason, and the recovery goes on.
#[test]
fn a_place_held_by_another_command_is_written_off() {
    let (dir, manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    manager
        .control
        .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
        .unwrap();
    manager
        .control
        .finish_in_journals(&id("u0"), CommandState::Activated, None, 95, &[place])
        .unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.unfinishable.len(), 1);
    assert!(
        recovered.unfinishable[0].1.contains("u0"),
        "{:?}",
        recovered
    );
    assert!(recovered.journaled.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
    assert_eq!(manager.control.places_of(&id("u0")).unwrap(), [place]);
}

fn wanted(names: &[&str]) -> std::collections::HashSet<[u8; 16]> {
    names.iter().map(|name| command_digest(&id(name))).collect()
}

/// The scan counts the whole frames before a short last frame, reads only the commands it is
/// asked for, skips a file beside the zones, follows a link to a zone, and reports a journal
/// damaged after its header, one whose header does not read, one whose header names another
/// zone, and one it cannot read at all.
#[test]
fn the_scan_reads_whole_frames_and_reports_what_it_cannot_read() {
    let (dir, _manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut second = Vec::new();
    Transaction {
        kind: Kind::Change,
        sequence: 2,
        serial_before: Serial::new(2),
        serial_after: Serial::new(3),
        time: 1,
        command: command_digest(&id("u2")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    }
    .write(&mut second)
    .unwrap();

    // A frame of `u2` cut by one octet is a short last frame: `u1` before it counts.
    let mut short = whole.clone();
    short.extend_from_slice(&second[..second.len() - 1]);
    std::fs::write(journal(&dir), &short).unwrap();
    assert!(matches!(
        zone::journal::read(&short).unwrap().end,
        zone::journal::End::Short { .. }
    ));
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1", "u2"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert_eq!(scan.places_in(&command_digest(&id("u1")), &[]), [place]);
    assert!(scan.places_in(&command_digest(&id("u2")), &[]).is_empty());
    assert!(scan.complete_for(&[]));
    assert!(
        journaled_commands(
            &zones,
            &wanted(&["u9"]),
            &|_, _, _| None,
            &Default::default()
        )
        .places
        .is_empty()
    );

    // Damage with a whole frame after it can hide a command, so the journal is unread.
    let mut damaged = whole.clone();
    damaged.extend_from_slice(&[0xff; 40]);
    damaged.extend_from_slice(&second);
    std::fs::write(journal(&dir), &damaged).unwrap();
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1", "u2"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert!(scan.places.is_empty());
    assert!(!scan.complete_for(&[]));
    std::fs::write(journal(&dir), &whole).unwrap();

    std::fs::write(zones.join(".DS_Store"), b"a file beside the zones").unwrap();
    std::fs::create_dir_all(zones.join("broken")).unwrap();
    std::fs::write(zones.join("broken").join(FILE), b"not a journal").unwrap();
    std::fs::create_dir_all(zones.join("moved")).unwrap();
    std::fs::copy(journal(&dir), zones.join("moved").join(FILE)).unwrap();
    std::fs::create_dir_all(zones.join("folder").join(FILE)).unwrap();
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert_eq!(
        scan.unread.iter().map(String::as_str).collect::<Vec<_>>(),
        ["broken", "folder", "moved"]
    );
    assert!(!scan.unlisted);
    assert!(!scan.complete_for(&[]));
}

/// A command whose journal could not be read stays at `received`, and the next start that
/// reads it finishes it. A zones directory that cannot be listed keeps every such command.
#[test]
fn a_command_whose_journal_cannot_be_read_waits() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    journal_naming(&dir, "u1");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::create_dir_all(journal(&dir)).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u1")]);
    assert!(!recovered.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);

    std::fs::remove_dir(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);

    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let _ = std::fs::remove_dir_all(&zones);
    std::fs::write(&zones, b"not a directory").unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// A zone directory that is a link is followed, as the writer follows it.
#[cfg(unix)]
#[test]
fn the_scan_follows_a_link_to_a_zone() {
    let (dir, _manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let elsewhere = dir.path().join("elsewhere");
    std::fs::rename(zones.join("example-test"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, zones.join("example-test")).unwrap();
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert_eq!(scan.places_in(&command_digest(&id("u1")), &[]), [place]);
    assert!(scan.complete_for(&[]));
}

/// A command that names no zone, as one from before migration 5, waits for every zone. Found
/// in one journal while another journal is unread, it waits: its other places can be in the
/// journal not read. The next start that reads both finishes it with both, and the highest
/// sequence of each journal moves. A change of the configuration left at `received` waits for
/// no zone, and is discarded whatever the journals say.
#[cfg(debug_assertions)]
#[test]
fn a_command_that_names_no_zone_waits_for_every_zone() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    forget_zones(&manager, "u1");
    manager
        .control
        .record(&id("c1"), &origin(), "a change", 110)
        .unwrap();
    let first = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    drop(other);
    let second_path = zones.join("other-zone").join(FILE);
    let bytes = std::fs::read(&second_path).unwrap();
    std::fs::remove_file(&second_path).unwrap();
    std::fs::create_dir_all(&second_path).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(recovered.discarded, [id("c1")]);
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());

    std::fs::remove_dir(&second_path).unwrap();
    std::fs::write(&second_path, &bytes).unwrap();
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    let mut places = manager.control.places_of(&id("u1")).unwrap();
    places.sort_by_key(|place| (place.journal, place.sequence));
    let second = JournalPlace {
        journal: header.id.octets(),
        sequence: 1,
    };
    let mut expected = vec![first, second];
    expected.sort_by_key(|place| (place.journal, place.sequence));
    assert_eq!(places, expected);
    assert_eq!(
        manager.control.highest_sequence(second.journal).unwrap(),
        Some(1)
    );
}

/// A journal that ends short of what the ledger knows is not a torn append: it lost a
/// transaction. The zone has no anchor, because the ledger records no row of the journal, so
/// the scan of the zone is not complete and the command waits.
#[test]
fn a_journal_behind_the_ledger_makes_the_command_wait() {
    let (dir, manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    manager
        .control
        .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
        .unwrap();
    manager
        .control
        .finish_in_journals(
            &id("u0"),
            CommandState::Activated,
            None,
            95,
            &[JournalPlace {
                journal: place.journal,
                sequence: 2,
            }],
        )
        .unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A link to nothing, in place of the zones, of a zone or of a journal, makes the command
/// wait: the target can come back. A journal whose sequence is past what the ledger holds
/// makes it wait too.
#[cfg(unix)]
#[test]
fn a_link_to_nothing_and_a_sequence_too_high_make_the_command_wait() {
    let nowhere = |dir: &tempfile::TempDir| dir.path().join("nowhere");
    let zones_of = |dir: &tempfile::TempDir| dir.path().join("state").join(crate::zones::DIR);
    // What a case makes under the state root: the zones, then where a link points.
    type Make = fn(&tempfile::TempDir, std::path::PathBuf, std::path::PathBuf);
    let cases: [(&str, Make); 4] = [
        ("zones", |_, zones, nowhere| {
            std::fs::remove_dir_all(&zones).unwrap();
            std::os::unix::fs::symlink(nowhere, zones).unwrap();
        }),
        ("zone", |_, zones, nowhere| {
            std::os::unix::fs::symlink(nowhere, zones.join("example-test")).unwrap();
        }),
        ("journal", |_, zones, nowhere| {
            std::fs::create_dir_all(zones.join("example-test")).unwrap();
            std::os::unix::fs::symlink(nowhere, zones.join("example-test").join(FILE)).unwrap();
        }),
        ("sequence", |_, zones, _| {
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: u64::MAX,
                base_checksum: [0; 32],
                replacement: None,
            };
            Journal::create(&zones, &header).unwrap();
        }),
    ];
    for (name, make) in cases {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        std::fs::create_dir_all(zones_of(&dir)).unwrap();
        make(&dir, zones_of(&dir), nowhere(&dir));
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u1")], "{name}");
    }
}

/// A command waits for the zones it names alone. A journal of another zone that does not read
/// leaves it decided, and a copy of its transaction in the journal of another zone gives it no
/// place there, because an update writes the journal of its own zone alone.
#[test]
fn a_command_of_another_zone_is_decided() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let first = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    drop(other);
    std::fs::create_dir_all(zones.join("gone-zone").join(FILE)).unwrap();
    // A link to nothing in place of a zone keeps only that zone undecided.
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("nowhere"), zones.join("dangling-zone")).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert!(recovered.waiting.is_empty(), "{:?}", recovered.waiting);
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [first]);
    assert_eq!(
        manager
            .control
            .highest_sequence(header.id.octets())
            .unwrap(),
        None
    );
}

/// A waiting update of a zone whose current journal is lost waits, and the command of another
/// zone is decided. The journal is in place and missing, as a file or with its directory, and a
/// waiting command names the zone, or names no zone, which reads every zone of the ledger. A
/// file of another journal of the zone is lost too. A name that is not a directory in place of
/// the zone does not read. Where the journal was never in place and its file is missing, it
/// took no append and is not lost, so the update is decided too.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_update_of_a_lost_zone_waits() {
    // What stands in place of the journal of the zone.
    #[derive(Debug, Clone, Copy)]
    enum Loss {
        File,
        Directory,
        OtherJournal,
        NotADirectory,
    }
    let cases = [
        ("in place, file missing", true, Loss::File, false, true),
        (
            "never in place, file missing",
            false,
            Loss::File,
            false,
            false,
        ),
        ("directory missing", true, Loss::Directory, false, true),
        (
            "directory missing, no zone named",
            true,
            Loss::Directory,
            true,
            true,
        ),
        ("another journal", true, Loss::OtherJournal, false, true),
        ("not a directory", false, Loss::NotADirectory, false, true),
    ];
    for (case, in_place, loss, no_zone, waits) in cases {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        // The zone is neither marked nor listed, so the journal made under the running
        // revision is its anchor, and the lost rule reads it.
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert!(
            record.journals.is_empty() && record.unmarked.is_empty(),
            "{case}"
        );
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        if in_place {
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        match loss {
            Loss::File => std::fs::remove_file(journal(&dir)).unwrap(),
            Loss::Directory => std::fs::remove_dir_all(zones.join("example-test")).unwrap(),
            Loss::OtherJournal => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    id: new_id(),
                    ..header.clone()
                };
                drop(Journal::create(&zones, &other).unwrap());
            }
            Loss::NotADirectory => {
                std::fs::remove_dir_all(zones.join("example-test")).unwrap();
                std::fs::write(zones.join("example-test"), b"a file").unwrap();
            }
        }
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        if no_zone {
            forget_zones(&manager, "u1");
        }
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", &["other-zone"], 101)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        if waits {
            assert_eq!(recovered.waiting, [id("u1")], "{case}");
            assert_eq!(recovered.discarded, [id("u2")], "{case}");
        } else {
            assert!(
                recovered.waiting.is_empty(),
                "{case}: {:?}",
                recovered.waiting
            );
            assert_eq!(recovered.discarded, [id("u1"), id("u2")], "{case}");
        }
    }
}

/// A listed zone with no anchor whose last recorded journal is in place, has no link out and
/// is missing keeps its waiting update, and so does one whose header is cut short.
/// With the file there and the ledger not past it, the scan of the zone is complete. Where the
/// last journal of the zone is not in place, the update is decided, whatever a journal of
/// another zone recorded after it.
#[test]
fn a_listed_zone_with_its_last_journal_missing_keeps_its_update() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let cases = [
        ("missing", true),
        ("there", false),
        ("missing, a later journal not in place", false),
        ("header cut short", true),
    ];
    for (case, waits) in cases {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        match case {
            "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
            "there" => {}
            "missing, a later journal not in place" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let later = new_id().octets();
                manager
                    .control
                    .record_journal(later, "example-test", 0, [0; 32], revision)
                    .unwrap();
                let other = new_id().octets();
                manager
                    .control
                    .record_journal(other, "other-zone", 0, [0; 32], revision)
                    .unwrap();
                manager.control.record_in_place(other).unwrap();
            }
            _ => {
                let bytes = std::fs::read(journal(&dir)).unwrap();
                std::fs::write(journal(&dir), &bytes[..10]).unwrap();
            }
        }
        manager
            .control
            .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 300)
            .unwrap();
        let recovered = manager.recover(400).unwrap();
        if waits {
            assert_eq!(recovered.waiting, [id("u9")], "{case}");
        } else {
            assert!(
                recovered.waiting.is_empty(),
                "{case}: {:?}",
                recovered.waiting
            );
            assert_eq!(recovered.discarded, [id("u9")], "{case}");
        }
    }
}

/// A ledger that cannot answer a read of the judge leaves the update waiting, rather than a
/// scan read as complete: the zones of its journals where the command names no zone, the links
/// that the chain reads, with a file or a missing one, and the highest sequence of the journal
/// in the file.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_the_judge_keeps_the_update_waiting() {
    for (case, table) in [
        ("the zones of the journals", "journals"),
        ("the links", "journal_links"),
        ("the links, no file", "journal_links"),
        ("the highest sequences", "journal_highest"),
    ] {
        // A running revision, so that the judge builds the chain of the zone.
        let (dir, manager, _live) = serving();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        match case {
            // No zone is on the disk, so only the ledger can name one.
            "the zones of the journals" => forget_zones(&manager, "u1"),
            // The zone that the command names has no directory, so its file is missing.
            "the links, no file" => {}
            _ => drop(journal_naming(&dir, "u9")),
        }
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u1")], "{case}");
    }
}

/// In a zone with no anchor, the point of the cut that made the journal in the file is a pair
/// that counts for it. Cut at 7 with the file ending at 3, the journal lost kept
/// frames, so the update waits, whether or not the ledger knows sequence 5 of the journal cut.
/// Cut at 3, nothing that counts is past the end, so the update is decided. A cut recorded out
/// of the journal in the file does not count for a zone with no anchor, so it leaves the update
/// decided too.
#[test]
fn a_pair_through_a_cut_keeps_an_update_of_a_zone_with_no_anchor() {
    let cases = [
        (7, true, false, true),
        (7, false, false, true),
        (3, true, false, false),
        (3, true, true, false),
    ];
    for (at, known, cut_out, waits) in cases {
        let (dir, manager) = crate::command::tests::manager();
        let first = new_id().octets();
        let second = new_id();
        // A revision that does not run, so the zone has no anchor.
        manager
            .control
            .record_journal(first, "example-test", 0, [0; 32], 99)
            .unwrap();
        manager.control.record_in_place(first).unwrap();
        if known {
            manager
                .control
                .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
                .unwrap();
            manager
                .control
                .finish_in_journals(
                    &id("u0"),
                    CommandState::Activated,
                    None,
                    95,
                    &[JournalPlace {
                        journal: first,
                        sequence: 5,
                    }],
                )
                .unwrap();
        }
        manager
            .control
            .record_replacement(
                second.octets(),
                "example-test",
                0,
                [0; 32],
                99,
                state::Replacement::Cut { from: first, at },
                state::FreezeRead::Unread,
            )
            .unwrap();
        manager.control.record_in_place(second.octets()).unwrap();
        if cut_out {
            let third = new_id().octets();
            manager
                .control
                .record_replacement(
                    third,
                    "example-test",
                    0,
                    [0; 32],
                    99,
                    state::Replacement::Cut {
                        from: second.octets(),
                        at: 1,
                    },
                    state::FreezeRead::Unread,
                )
                .unwrap();
            manager.control.record_in_place(third).unwrap();
        }
        let header = Header {
            zone: example_test(),
            id: second,
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at,
                from: zone::journal::JournalId::new(first),
            }),
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let mut journal = Journal::create(&zones, &header).unwrap();
        for sequence in 1..=3 {
            journal
                .append(&Transaction {
                    kind: Kind::Change,
                    sequence,
                    serial_before: Serial::new(1),
                    serial_after: Serial::new(2),
                    time: 1,
                    command: command_digest(&id(&format!("old{sequence}"))),
                    removed: Vec::new(),
                    added: Vec::new(),
                    noted: Vec::new(),
                })
                .unwrap();
        }
        drop(journal);
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        if waits {
            assert_eq!(
                recovered.waiting,
                [id("u1")],
                "cut at {at}, {known}, {cut_out}"
            );
        } else {
            let waiting = &recovered.waiting;
            assert!(
                waiting.is_empty(),
                "cut at {at}, {known}, {cut_out}: {waiting:?}"
            );
            assert_eq!(
                recovered.discarded,
                [id("u1")],
                "cut at {at}, {known}, {cut_out}"
            );
        }
    }
}

/// A command that names no zone and wrote to two journals is finished with both places, and
/// the highest sequence of each moves.
#[cfg(debug_assertions)]
#[test]
fn a_command_in_two_journals_gets_both_places() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    forget_zones(&manager, "u1");
    let first = journal_naming(&dir, "u1");
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 4,
        base_checksum: [0; 32],
        replacement: None,
    };
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 5,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    let second = JournalPlace {
        journal: header.id.octets(),
        sequence: 5,
    };
    manager.recover(200).unwrap();
    let mut places = manager.control.places_of(&id("u1")).unwrap();
    places.sort_by_key(|place| (place.journal, place.sequence));
    let mut expected = vec![first, second];
    expected.sort_by_key(|place| (place.journal, place.sequence));
    assert_eq!(places, expected);
    assert_eq!(
        manager.control.highest_sequence(second.journal).unwrap(),
        Some(5)
    );
}

/// One recovery that meets a change of the configuration at `received`, an update in a
/// journal and an update in none decides each in its own way.
#[test]
fn a_mixed_recovery_decides_each_command() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record(&id("c1"), &origin(), "a change", 90)
        .unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 110)
        .unwrap();
    journal_naming(&dir, "u1");
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert_eq!(recovered.discarded, [id("c1"), id("u2")]);
    assert!(recovered.waiting.is_empty());
}

/// The real path: the append is on disk, the publish panics before the outcome, and the next
/// start finishes the command from its journal.
#[test]
fn an_update_whose_publish_panicked_is_finished_at_the_next_start() {
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_update(command("u1", add("a", 1)), 200)
    }));
    assert!(first.is_err());
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let restarted = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let recovered = restarted.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    let places = restarted.control.places_of(&id("u1")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].sequence, 1);
    // A retry of the command gets the answer of a change that was made.
    assert_eq!(
        restarted
            .submit_update(command("u1", add("a", 1)), 400)
            .unwrap(),
        UpdateDone::Repeated
    );
}

/// The marks of the running generation alone tell that a journal lost a transaction: a journal
/// cut to its header, missing, or cut below its header, while the marks name its transaction 1
/// and the ledger holds no place and no highest sequence of it. The command waits, and the
/// start after the journal comes back finishes it. A record of the generation that cannot be
/// read waits too.
#[test]
fn the_marks_alone_keep_a_command_waiting() {
    type Damage = fn(&std::path::Path, &[u8], usize);
    let cases: [(&str, Damage); 5] = [
        ("cut to its header", |path, _, header| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..header]).unwrap();
        }),
        ("missing", |path, _, _| std::fs::remove_file(path).unwrap()),
        ("cut below its header", |path, _, _| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..10]).unwrap();
        }),
        ("its zone directory gone", |path, _, _| {
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }),
        ("the zones directory gone", |path, _, _| {
            std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap()).unwrap();
        }),
    ];
    for (name, damage) in cases {
        let (dir, manager, _live) = serving();
        let place = journal_naming(&dir, "u2");
        let served = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(place.journal, "example-test", 0, [0; 32], served)
            .unwrap();
        manager.control.record_in_place(place.journal).unwrap();
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
            .unwrap();
        generation(&manager, "note", note(), 160);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.journals[0].head.sequence, 1, "{name}: marked at 1");
        let whole = std::fs::read(journal(&dir)).unwrap();
        let (_, header) = Header::read(&whole).unwrap();
        damage(&journal(&dir), &whole, header);
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u2")], "{name}");
        std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
        std::fs::write(journal(&dir), &whole).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(
            recovered.journaled,
            [id("u2")],
            "{name}: the journal came back"
        );
    }

    // A pointer to a revision that has no record leaves the marks unknown: the update waits,
    // and `recover` returns. The check of the running generation then stops the start in the
    // binary. A pointer that does not read stops `recover`, and the update is not decided
    // before that.
    for (pointer, starts) in [("99\n", true), ("not a number\n", false)] {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
            .unwrap();
        std::fs::write(
            dir.path().join("state").join("generations").join("current"),
            pointer,
        )
        .unwrap();
        let recovered = manager.recover(200);
        assert_eq!(recovered.is_ok(), starts, "{pointer}");
        if let Ok(recovered) = recovered {
            assert_eq!(recovered.waiting, [id("u2")], "{pointer}");
        }
        assert_eq!(
            manager.control.get(&id("u2")).unwrap().unwrap().state,
            CommandState::Received,
            "{pointer}"
        );
    }
}

/// A header cut short in a zone that the running generation neither marks nor lists is treated
/// as holding no transaction, even where the file was a whole journal with a transaction before
/// the cut: the scan is complete, and a command that no journal holds is discarded.
#[test]
fn a_short_header_in_an_unmarked_zone_holds_nothing() {
    let (dir, manager) = crate::command::tests::manager();
    journal_naming(&dir, "someone-else");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..10]).unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert!(scan.complete_for(&[]));
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
        .unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.discarded, [id("u1")]);
}

/// A journal cut under a new id (`tadoru zone journal cut`), holding its header alone, is read
/// whole: the marks of the old id say nothing of it, and a command that no journal holds is
/// discarded. A journal replaced by another without a cut reads the same today.
#[test]
fn a_journal_cut_under_a_new_id_is_read() {
    let (dir, manager, _live) = serving();
    let old = journal_naming(&dir, "someone-else");
    generation(&manager, "note", note(), 150);
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut {
            at: 0,
            from: zone::journal::JournalId::new(old.journal),
        }),
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    std::fs::write(journal(&dir), &bytes).unwrap();
    manager
        .control
        .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 160)
        .unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.discarded, [id("u1")]);
    assert!(recovered.waiting.is_empty());
}

/// A zone that the running generation lists as unmarked has a journal with history, so its
/// journal missing is a lost journal, and the command waits.
#[test]
fn a_missing_journal_of_a_listed_zone_keeps_the_command_waiting() {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(&manager, "back", Payload::Rollback { to: 1 }, 260);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(record.journals.is_empty());
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 300)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let recovered = manager.recover(400).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// The scan reads the marks after the staged commands are settled: a generation left staged
/// that marks the journal is activated first, and its marks keep the update waiting where
/// the journal lost the transaction they name. The start after the journal comes back
/// finishes it.
#[cfg(debug_assertions)]
#[test]
fn the_scan_reads_the_marks_of_the_generation_the_recovery_activates() {
    use crate::generation::{JournalMark, Marks, ZoneMarks};
    let (dir, manager, _live) = serving();
    let place = journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    let whole = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&whole).unwrap();
    let mark = |sequence: u64, checksum: [u8; 32]| JournalMark {
        journal: place.journal,
        sequence,
        checksum,
    };
    let mut files = manager.current_files(Some(1)).unwrap();
    files.insert(
        std::path::PathBuf::from("notes/a.md"),
        (b"x\n".to_vec(), crate::generation::Scope::Shared),
    );
    let marks = Marks {
        zones: vec![ZoneMarks {
            zone: "example-test".into(),
            base: mark(0, [0; 32]),
            head: mark(1, reading.transactions[0].1),
        }],
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
    };
    let staged = manager
        .generations
        .stage_with_marks(2, Some(1), &files, Vec::new(), marks)
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .record(&id("c2"), &origin(), "a change", 160)
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());
    let (_, header) = Header::read(&whole).unwrap();
    std::fs::write(journal(&dir), &whole[..header]).unwrap();

    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.finished, [id("c2")]);
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::write(journal(&dir), &whole).unwrap();
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
    assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [place]);
}

/// A record of the running generation that does not decode keeps the update undecided, and
/// the start then stops on that record.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_decode_keeps_the_update_undecided() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("add-zone"), b"not a generation");
    manager
        .control
        .set_state(&id("add-zone"), CommandState::Activated, None, 160)
        .unwrap();
    assert!(manager.recover(200).is_err());
    assert_eq!(
        manager.control.get(&id("u2")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A pointer that is gone while the store holds a revision is not a first boot: the marks are
/// not known, so the update waits.
#[test]
fn a_lost_pointer_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    std::fs::remove_file(dir.path().join("state").join("generations").join("current")).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// A store of the generations that is a link to nothing is not a first boot either: the
/// update waits, and it finishes once the store is back.
#[cfg(unix)]
#[test]
fn a_store_that_is_a_link_to_nothing_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    let store = dir.path().join("state").join("generations");
    let moved = dir.path().join("state").join("generations.moved");
    std::fs::rename(&store, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::remove_file(&store).unwrap();
    std::fs::rename(&moved, &store).unwrap();
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
}

/// A state root moved away after the open, with a link to nothing in its place, is not a
/// first boot either: the update waits, and it finishes once the state root is back.
#[cfg(unix)]
#[test]
fn a_state_root_that_is_gone_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    let state = dir.path().join("state");
    let moved = dir.path().join("state.moved");
    std::fs::rename(&state, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &state).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::remove_file(&state).unwrap();
    std::fs::rename(&moved, &state).unwrap();
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
}

/// A missing pointer in a store that cannot be listed is not a first boot either: the update
/// stays at `received` at this start. The start refuses this state before the recovery, so no
/// adopt hides the marks.
#[cfg(unix)]
#[test]
fn a_lost_pointer_in_a_store_that_cannot_be_listed_keeps_the_update_received() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
        .unwrap();
    let store = dir.path().join("state").join("generations");
    std::fs::remove_file(store.join("current")).unwrap();
    // The pointer path still resolves to nothing, and the listing fails.
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o300)).unwrap();
    if std::fs::read_dir(&store).is_ok() {
        // Running as root, which lists it anyway, and then this proves nothing.
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let recovered = manager.recover(200);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    if let Ok(recovered) = recovered {
        assert_eq!(recovered.waiting, [id("u2")]);
    }
    assert_eq!(
        manager.control.get(&id("u2")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A manager that serves ten zones of 100,000 records, `zone::MAX_SET_RECORDS` in all, for the
/// measures below. Each zone holds the SOA, the NS of its apex and its address, and its hosts,
/// and its policy lets [`sender`] change it. The first update of `zone0` made its journal.
struct Million {
    _dir: tempfile::TempDir,
    manager: ConfigManager,
    live: Arc<Live>,
    /// The time of the last command, in seconds.
    clock: i64,
}

impl Million {
    const ZONES: usize = 10;
    const HOSTS: usize = zone::MAX_RECORDS - 3;

    fn apex(at: usize) -> String {
        format!("zone{at}.test")
    }

    /// The address that host `host` starts with.
    fn address(host: usize) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"))
    }

    /// The name of host `host` of `zone0`.
    fn owner(host: usize) -> String {
        format!("host{host}.group{}.{}", host % 100, Self::apex(0))
    }

    fn id() -> zone::ZoneId {
        zone::ZoneId::new("zone0").expect("an id")
    }

    /// The set, served, and the first update of `zone0`.
    fn new() -> Self {
        let started = std::time::Instant::now();
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let mut files = Vec::new();
        for at in 0..Self::ZONES {
            let origin = Self::apex(at);
            let mut records = format!(
                "$TTL 300\n\
                 @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.{origin}.\n\
                 ns IN A 192.0.2.1\n"
            );
            for host in 0..Self::HOSTS {
                records.push_str(&format!(
                    "host{host}.group{} IN A {}\n",
                    host % 100,
                    Self::address(host)
                ));
            }
            let path = |name: &str| std::path::PathBuf::from(format!("zones/zone{at}/{name}"));
            files.push(Payload::CreateFile {
                path: path("zone.toml"),
                content: meta(&origin),
            });
            files.push(Payload::CreateFile {
                path: path("records.zone"),
                content: records,
            });
        }
        manager
            .submit(
                Command {
                    id: id("add-zones"),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::Batch(files),
                },
                100,
            )
            .expect("the generation of one million records");
        let held: usize = live
            .snapshot()
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(|zone| zone.holds().count())
            .sum();
        assert_eq!(held, zone::MAX_SET_RECORDS, "the records of the set");
        println!(
            "setup: the generation of the set took {:?}",
            started.elapsed()
        );
        let mut million = Self {
            _dir: dir,
            manager,
            live,
            clock: 200,
        };
        // The first update makes the journal, which every later one opens.
        million.apply("first", Self::moved(0, 0));
        million
    }

    /// One record of the update section: of class IN with a lifetime of 300, or of class NONE,
    /// which deletes that record.
    fn record(name: &str, class: dns_proto::Class, rdata: dns_proto::RData<'static>) -> Vec<u8> {
        let ttl = if class == dns_proto::Class::IN {
            300
        } else {
            0
        };
        let mut out = Vec::new();
        dns_proto::Record::new(
            dns_proto::Name::from_text(name).expect("a name"),
            class,
            dns_proto::Ttl::new(ttl).expect("a lifetime"),
            rdata,
        )
        .write(&mut out)
        .expect("a record");
        out
    }

    /// An update of `zone0` with these records in its update section.
    fn message(records: &[Vec<u8>]) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0];
        bytes.extend_from_slice(&u16::try_from(records.len()).expect("a count").to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        dns_proto::Name::from_text(&Self::apex(0))
            .expect("the apex")
            .write(&mut bytes);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        for record in records {
            bytes.extend_from_slice(record);
        }
        Update::parse(&bytes).expect("an update").into_owned()
    }

    /// Host `host` moves from the address it started with to 192.168.x.y, numbered by `step`:
    /// its record goes and the new one comes, so the zone keeps its size.
    fn moved(host: usize, step: usize) -> Update<'static> {
        let next =
            std::net::Ipv4Addr::from(0xc0a8_0000 + u32::try_from(step).expect("a step number"));
        Self::message(&[
            Self::record(
                &Self::owner(host),
                dns_proto::Class::NONE,
                dns_proto::RData::A(Self::address(host)),
            ),
            Self::record(
                &Self::owner(host),
                dns_proto::Class::IN,
                dns_proto::RData::A(next),
            ),
        ])
    }

    /// An add of a record that a host holds, which changes nothing.
    fn unchanged() -> Update<'static> {
        let host = Self::HOSTS / 2;
        Self::message(&[Self::record(
            &Self::owner(host),
            dns_proto::Class::IN,
            dns_proto::RData::A(Self::address(host)),
        )])
    }

    fn command(name: &str, update: Update<'static>) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate {
                zone: "zone0".into(),
            },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: Self::id(),
                update,
                sender: sender(),
                transport: Transport::Tcp,
            },
        }
    }

    /// The time of the next command.
    fn tick(&mut self) -> i64 {
        self.clock += 1;
        self.clock
    }

    /// Send `update` as command `name`, which applies, and give the time it took. The
    /// command is built before the clock starts.
    fn apply(&mut self, name: &str, update: Update<'static>) -> std::time::Duration {
        let command = Self::command(name, update);
        let now = self.tick();
        let (took, done) = timed(|| self.manager.submit_update(command, now));
        assert_eq!(done.expect("an update"), UpdateDone::Applied);
        took
    }

    /// Hold that the journal of `zone0` has `total` transactions, and `after_base` of them after
    /// the base that the live revision records for it, so a phase runs on the journal that its
    /// label names.
    fn journal_holds(&self, total: usize, after_base: usize) {
        let zones = self.manager.roots.state.path.join(crate::zones::DIR);
        let (_, reading) =
            Journal::open_reading(&zones, &Self::id()).expect("the journal of zone0");
        let record = self
            .manager
            .recorded_generation(self.live.revision())
            .expect("the record of the live revision")
            .expect("a record of the live revision");
        let base = record
            .journals
            .iter()
            .find(|marks| marks.zone == "zone0")
            .map_or(0, |marks| marks.base.sequence);
        let after = reading
            .transactions
            .iter()
            .filter(|(transaction, _)| transaction.sequence > base)
            .count();
        assert_eq!(
            (reading.transactions.len(), after),
            (total, after_base),
            "the journal of zone0: its transactions, and those after the base {base}"
        );
    }
}

/// Print the median and the most of `times`, under `label`.
fn report(label: &str, mut times: Vec<std::time::Duration>) {
    times.sort_unstable();
    let middle = times[times.len() / 2];
    let most = times[times.len() - 1];
    println!(
        "{label}: median {middle:?}, most {most:?}, {} runs",
        times.len()
    );
}

/// Run `step`, and give how long it took and what it gave. The clock stops before the caller
/// looks at the output or drops it, so neither counts.
fn timed<T>(step: impl FnOnce() -> T) -> (std::time::Duration, T) {
    let started = std::time::Instant::now();
    let output = step();
    (started.elapsed(), output)
}

/// How long step 3 of an update takes on a set of one million records, phase by phase, and
/// what a whole update costs beside it, for the benchmarks. Ignored, because
/// it builds ten zones of 100,000 records ([`Million`]):
/// `cargo test --release -p config --lib -- --ignored --nocapture measure_step_three`.
///
/// The update of `zone0` that changes it gives one host a new address, so the zone keeps its
/// size. The update that changes nothing adds a record that the zone holds. The phases of step 3
/// are timed one by one: `bound`, which decodes the record of the live revision and opens the
/// journal with its three syncs of directories and its read; `Zone::update`;
/// `Zones::with_zone`; and `cross_file::check`. The whole `submit_update` is timed for an
/// update that changes nothing, which ends at its decision, and for one that changes the zone,
/// which also appends, syncs, publishes and records. `bound` reads the whole journal, so
/// `bound` and the update that changes nothing are timed with the journal at one transaction
/// and again at `GROWN`, each checked before it runs.
///
/// Each timed part holds the step alone. Its input is built before the clock starts, and its
/// output is dropped after the clock stops. A whole call still drops what it builds or
/// replaces inside its time, as the server does: the zone that `Zone::update` built where
/// nothing changes, what `bound` gave, and the zones that a publish replaces. Every phase runs again and again on the files
/// that the one before read, so the page cache holds them: the numbers are warm.
#[test]
#[ignore]
fn measure_step_three() {
    /// How many times each phase runs.
    const RUNS: usize = 20;
    /// The transactions in the journal for the second reading of `bound`.
    const GROWN: usize = 100;

    let started = std::time::Instant::now();
    let mut million = Million::new();
    let id0 = Million::id();

    // `bound` and the update that changes nothing, with the journal at `transactions`.
    let journal_phases = |million: &mut Million, transactions: usize| {
        million.journal_holds(transactions, transactions);
        let revision = million.live.revision();
        let bound: Vec<_> = (0..RUNS)
            .map(|_| {
                let (took, bound) = timed(|| million.manager.bound(&id0, revision));
                drop(bound.expect("the bound of zone0"));
                took
            })
            .collect();
        report(&format!("bound, journal of {transactions}"), bound);
        let nothing: Vec<_> = (0..RUNS)
            .map(|run| {
                let name = format!("nothing-{transactions}-{run}");
                let command = Million::command(&name, Million::unchanged());
                let now = million.tick();
                let (took, done) = timed(|| million.manager.submit_update(command, now));
                assert_eq!(done.expect("an update"), UpdateDone::Unchanged);
                took
            })
            .collect();
        report(
            &format!("submit_update that changes nothing, journal of {transactions}"),
            nothing,
        );
    };
    journal_phases(&mut million, 1);

    // The phases of step 3 that read no journal, on the zone and the set served now.
    let published = million.live.snapshot();
    let before = published
        .zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == &id0)
        .expect("zone0");
    assert_eq!(before.holds().count(), zone::MAX_RECORDS, "zone0");
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_979_200);
    let change = Million::moved(1, 1);
    let mut kept = None;
    let updates: Vec<_> = (0..RUNS)
        .map(|_| {
            let (took, applied) =
                timed(|| before.update(&change, zone::SerialScheme::default(), at));
            let applied = applied.expect("the update applies");
            // The first zone stays for the phases below, and every other one goes here.
            if kept.is_none() {
                kept = Some(applied);
            }
            took
        })
        .collect();
    report("Zone::update", updates);
    let after = kept.expect("an applied update").zone;
    assert_eq!(after.holds().count(), zone::MAX_RECORDS, "zone0 after");
    let zones = &published.zones;
    let mut kept = None;
    let sets: Vec<_> = (0..RUNS)
        .map(|_| {
            let zone = after.clone();
            let (took, with) = timed(move || zones.with_zone(zone));
            let with = with.expect("the set");
            if kept.is_none() {
                kept = Some(with);
            }
            took
        })
        .collect();
    report("Zones::with_zone", sets);
    let with = kept.expect("a set");
    let checks: Vec<_> = (0..RUNS)
        .map(|_| {
            let (took, checked) = timed(|| {
                crate::cross_file::check(
                    &million.manager.roots.config.path,
                    &published.blocking,
                    &published.clients,
                    Some(&published.node),
                    &published.server,
                    &with,
                    &published.stubs,
                )
            });
            checked.expect("the set passes");
            took
        })
        .collect();
    report("cross_file::check", checks);
    drop(with);
    drop(published);

    // Whole updates that change the zone, until the journal holds `GROWN` transactions.
    let changes: Vec<_> = (1..GROWN)
        .map(|step| million.apply(&format!("move-{step}"), Million::moved(step, step)))
        .collect();
    report("submit_update that changes the zone", changes);
    journal_phases(&mut million, GROWN);
    println!("the whole measurement took {:?}", started.elapsed());
}

/// How long a checkpoint through `ConfigManager::checkpoint` takes on the zones of
/// [`Million`], for the benchmarks. A checkpoint holds the lock of the
/// applier while it writes the zone and makes a revision of the whole set, so an update waits
/// behind it as long as it runs. Ignored, for the reason of [`Million`]:
/// `cargo test --release -p config --lib -- --ignored --nocapture measure_a_checkpoint`.
///
/// The first checkpoint takes a journal of `GROWN` transactions. Each of the next `CHECKPOINTS`
/// takes the one update before it. Then the first update after them, which binds the zone to
/// the revision of the checkpoint. The journal is checked before each checkpoint.
#[test]
#[ignore]
fn measure_a_checkpoint() {
    /// The transactions in the journal for the first checkpoint.
    const GROWN: usize = 100;
    /// How many checkpoints come after the first, each after one update.
    const CHECKPOINTS: usize = 3;

    let started = std::time::Instant::now();
    let mut million = Million::new();
    let id0 = Million::id();
    for step in 1..GROWN {
        million.apply(&format!("move-{step}"), Million::moved(step, step));
    }
    let checkpoint = |million: &mut Million| {
        let now = million.tick();
        let (took, done) = timed(|| {
            million
                .manager
                .checkpoint(&id0, crate::command::tests::by_hand(), now)
        });
        let done = done.expect("the checkpoint");
        assert!(
            matches!(done, super::super::Checkpointed::Made(_)),
            "{done:?}"
        );
        took
    };
    million.journal_holds(GROWN, GROWN);
    let first = checkpoint(&mut million);
    report(
        &format!("checkpoint of zone0, journal of {GROWN}"),
        vec![first],
    );
    let next: Vec<_> = (1..=CHECKPOINTS)
        .map(|run| {
            million.apply(&format!("before-{run}"), Million::moved(GROWN + run, run));
            million.journal_holds(GROWN + run, 1);
            checkpoint(&mut million)
        })
        .collect();
    report("checkpoint of zone0, after one update", next);
    let after = million.apply(
        "after",
        Million::moved(GROWN + CHECKPOINTS + 1, CHECKPOINTS + 1),
    );
    report("submit_update after a checkpoint", vec![after]);
    println!("the whole measurement took {:?}", started.elapsed());
}

/// The journal of `dir` as a prune leaves it after its rename and before the ledger takes the
/// new base: header base `base`, with the checksum of that frame, and every frame past it, byte
/// for byte.
fn pruned_by_hand(dir: &tempfile::TempDir, base: u64) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let checksum = reading
        .transactions
        .iter()
        .find(|(transaction, _)| transaction.sequence == base)
        .map(|(_, checksum)| *checksum)
        .unwrap();
    let header = Header {
        base,
        base_checksum: checksum,
        ..reading.header.clone()
    };
    let mut pruned = Vec::new();
    header.write(&mut pruned);
    for (transaction, _) in reading
        .transactions
        .iter()
        .filter(|(transaction, _)| transaction.sequence > base)
    {
        transaction.write(&mut pruned).unwrap();
    }
    std::fs::write(journal(dir), pruned).unwrap();
}

/// A marked zone whose checkpoint marks transaction 3, with one update after it, and its
/// journal as a prune to 3 left it before the ledger took the base. Gives the journal.
fn pruned_before_the_ledger() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    manager
        .submit_update(command("u4", add("d", 4)), 310)
        .unwrap();
    let journal = manager.control.places_of(&id("u4")).unwrap()[0].journal;
    drop(manager);
    pruned_by_hand(&dir, 3);
    (dir, journal)
}

/// A crash between the rename of a prune and the record of its base leaves a file whose base is
/// above the ledger. The start serves the zone, with the update past the base, and the ledger
/// takes the base of the file.
#[test]
fn a_start_takes_the_base_of_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    assert_eq!(
        stopped(&dir)
            .control
            .journal(journal)
            .unwrap()
            .unwrap()
            .base,
        0
    );
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "d"));
    let row = manager.control.journal(journal).unwrap().unwrap();
    assert_eq!(row.base, 3);
    manager
        .submit_update(command("u5", add("e", 5)), 400)
        .unwrap();
    assert!(serves(&live, "e"));
}

/// The same crash, with a damaged tail after it: the start stops the zone and leaves the
/// ledger below the file, and a cut takes the base of the file and raises the ledger to it.
/// Review found a cut that refused any base but the ledger's.
#[test]
fn a_cut_takes_the_base_of_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    let mut bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(super::tests::journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut of the damaged tail");
    };
    assert_eq!((cut.at(), cut.base()), (4, 3));
    let stopped = stopped(&dir);
    assert_eq!(stopped.control.journal(journal).unwrap().unwrap().base, 3);
    drop(stopped);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "d"));
}

/// The journal of `dir` with its header changed by `change`, and its frames as they are.
fn header_changed(dir: &tempfile::TempDir, change: impl FnOnce(&mut Header)) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    change(&mut header);
    let mut changed = Vec::new();
    header.write(&mut changed);
    changed.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(dir), changed).unwrap();
}

/// A marked zone with a checkpoint at 3 and an update after it, stopped. Gives the journal.
fn checkpointed_at_three() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    manager
        .submit_update(command("u4", add("d", 4)), 310)
        .unwrap();
    let journal = manager.control.places_of(&id("u4")).unwrap()[0].journal;
    (dir, journal)
}

/// A command at `received` whose transaction 5 the file of `dir` holds, for the recovery.
fn waiting_at_five(dir: &tempfile::TempDir) -> ConfigManager {
    let manager = stopped(dir);
    manager
        .control
        .record_without_revision(&id("u5"), &origin(), "update", &["example-test"], 400)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(5),
        serial_after: Serial::new(6),
        time: 400,
        command: command_digest(&id("u5")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    manager
}

/// A file whose header base is the base of the ledger with another checksum, and one whose base
/// is below the base of the ledger, are damage by the rule of the header base. The start stops
/// the zone, and the recovery leaves a command that waits for it at `received`. Review found
/// both served, and a command finished.
#[test]
fn a_file_base_that_breaks_the_rule_stops_the_zone() {
    let broken = |case: &str| {
        let (dir, journal) = checkpointed_at_three();
        match case {
            "checksum" => header_changed(&dir, |header| header.base_checksum[0] ^= 1),
            _ => {
                let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let checksum = reading.transactions[1].1;
                stopped(&dir)
                    .control
                    .record_pruned_base(journal, 2, checksum)
                    .unwrap();
            }
        }
        dir
    };
    for case in ["checksum", "below"] {
        let dir = broken(case);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{case}: {:?}", replayed.stopped);

        let dir = broken(case);
        let manager = waiting_at_five(&dir);
        let recovered = manager.recover(500).unwrap();
        assert!(recovered.journaled.is_empty(), "{case}: {recovered:?}");
        assert_eq!(
            manager.control.get(&id("u5")).unwrap().unwrap().state,
            CommandState::Received,
            "{case}"
        );
    }
}

/// A file raised above the floor of its chain, with a command at `received` whose transaction
/// it holds: the start stops the zone, so the recovery leaves the command waiting. Review found
/// the recovery reading a raised file by its end alone, and finishing the command.
#[test]
fn a_raised_file_that_lacks_its_floor_leaves_the_command_waiting() {
    let (dir, _journal) = checkpointed_at_three();
    pruned_by_hand(&dir, 4);
    let manager = waiting_at_five(&dir);
    let recovered = manager.recover(500).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u5")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("the journal does not hold"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A zone that the revision lists as unmarked, with no anchor, whose file base is below the
/// base that the ledger records: the start stops it, where it would serve its files, and the
/// recovery leaves a command that waits for it. Review found the listed zone read past the rule
/// of the header base.
#[test]
fn a_listed_zone_keeps_the_rule_of_the_base() {
    let broken = || {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        let journal_id = manager.control.places_of(&id("u2")).unwrap()[0].journal;
        let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
        let checksum = zone::journal::read(&bytes).unwrap().transactions[0].1;
        manager
            .control
            .record_pruned_base(journal_id, 1, checksum)
            .unwrap();
        drop(manager);
        dir
    };
    let dir = broken();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("is below the base 1"),
        "{}",
        replayed.stopped[0].1
    );
    let dir = broken();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(&id("u3"), &origin(), "update", &["example-test"], 400)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 3,
        serial_before: Serial::new(3),
        serial_after: Serial::new(4),
        time: 400,
        command: command_digest(&id("u3")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(file);
    let recovered = manager.recover(500).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u3")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A file raised to the floor that holds the floor, but a frame of another checksum at the
/// head mark of the running revision: the start stops the zone for its marks, so the recovery
/// leaves the command waiting. The rule of the marks alone refuses it.
#[test]
fn a_raised_file_with_another_head_leaves_the_command_waiting() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    manager
        .submit_update(command("u4", add("d", 4)), 310)
        .unwrap();
    // A revision that marks the head at 4.
    generation(&manager, "note", note(), 320);
    drop(manager);
    pruned_by_hand(&dir, 3);
    // Frame 4 again, at another time, so its checksum is not that of the head mark.
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let mut changed = Vec::new();
    reading.header.write(&mut changed);
    for (transaction, _) in &reading.transactions {
        let mut transaction = transaction.clone();
        if transaction.sequence == 4 {
            transaction.time += 1;
        }
        transaction.write(&mut changed).unwrap();
    }
    std::fs::write(journal(&dir), changed).unwrap();
    let manager = waiting_at_five(&dir);
    let recovered = manager.recover(500).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u5")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("the marks of the revision"),
        "{}",
        replayed.stopped[0].1
    );
}

/// Each rule of the reading of a file refuses alone: a base below the ledger, a counted mark
/// with another checksum where the floor holds, and a floor that the file lacks where no mark
/// is given. Review found the one test of a raised file with its marks and its floor at the
/// same point, so a break of either rule passed it.
#[test]
fn each_rule_of_the_reading_of_a_file_refuses_alone() {
    let journal = [7; 16];
    let header = |base: u64, checksum: u8| Header {
        zone: example_test(),
        id: zone::journal::JournalId::new(journal),
        base,
        base_checksum: [checksum; 32],
        replacement: None,
    };
    let mark = |sequence: u64, checksum: u8| crate::generation::JournalMark {
        journal,
        sequence,
        checksum: [checksum; 32],
    };
    let ledger = [crate::journal::chain::Recorded {
        id: journal,
        zone: Some("example-test"),
        base: 0,
        base_checksum: [0; 32],
        remake: false,
        first_revision: Some(1),
        replaces: None,
    }];
    let chain_of = |file: &Header| {
        chain(
            "example-test",
            2,
            &Standing::Marked(mark(3, 3)),
            &ledger,
            Some(file),
        )
        .expect("a chain")
    };
    // The file holds frames 4 and 5, with their checksums 4 and 5.
    let frame = |sequence: u64| {
        (4..=5)
            .contains(&sequence)
            .then(|| [u8::try_from(sequence).unwrap(); 32])
    };
    let marks = |head: crate::generation::JournalMark| crate::generation::ZoneMarks {
        zone: String::from("example-test"),
        base: mark(3, 3),
        head,
    };
    let at_three = header(3, 3);
    let whole = marks(mark(4, 4));
    assert_eq!(
        unheld_by_file(
            &chain_of(&at_three),
            Some((3, [3; 32])),
            &at_three,
            Some(&whole),
            frame
        ),
        None
    );
    let below = unheld_by_file(
        &chain_of(&at_three),
        Some((4, [4; 32])),
        &at_three,
        None,
        frame,
    );
    assert!(below.is_some_and(|reason| reason.contains("is below the base 4")));
    // The floor and the base mark are the header base. The head mark has another checksum.
    let other = marks(mark(4, 9));
    let unheld = unheld_by_file(
        &chain_of(&at_three),
        Some((3, [3; 32])),
        &at_three,
        Some(&other),
        frame,
    );
    assert!(unheld.is_some_and(|reason| reason.contains("the marks of the revision")));
    // A file raised to 4 above the floor 3, with no mark to read.
    let at_four = header(4, 4);
    let floor = unheld_by_file(
        &chain_of(&at_four),
        Some((0, [0; 32])),
        &at_four,
        None,
        frame,
    );
    assert!(floor.is_some_and(|reason| reason.contains("the point that its files start from")));
}

/// A zone with no anchor whose file base is below the base that the ledger records breaks the
/// rule of the header base, as a zone with one does: the start stops it, where it would serve
/// its files, and the recovery leaves a command that waits for it. The journal was made under
/// the revision before the running one, so the zone has no anchor.
#[test]
fn a_zone_with_no_anchor_keeps_the_rule_of_the_base() {
    let frame = |sequence: u64, name: &str| Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(u32::try_from(sequence).unwrap()),
        serial_after: Serial::new(u32::try_from(sequence + 1).unwrap()),
        time: 160,
        command: command_digest(&id(name)),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    };
    let broken = || {
        let (dir, manager, _live) = serving();
        let made_under = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 150);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let journal_id = header.id.octets();
        manager
            .control
            .record_journal(journal_id, "example-test", 0, [0; 32], made_under)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let mut file = Journal::create(&zones, &header).unwrap();
        manager.control.record_in_place(journal_id).unwrap();
        file.append(&frame(1, "nobody")).unwrap();
        drop(file);
        let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
        let checksum = zone::journal::read(&bytes).unwrap().transactions[0].1;
        manager
            .control
            .record_pruned_base(journal_id, 1, checksum)
            .unwrap();
        drop(manager);
        dir
    };
    let dir = broken();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("is below the base 1"),
        "{}",
        replayed.stopped[0].1
    );
    let dir = broken();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(&id("u3"), &origin(), "update", &["example-test"], 400)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&frame(2, "u3")).unwrap();
    drop(file);
    let recovered = manager.recover(500).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u3")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A file that a prune raised, with a frame past it that does not replay, stops the zone, and
/// the ledger keeps its base: the start takes the base of a file only for a zone that it runs.
/// Review found the base taken before the checks that stop the zone.
#[test]
fn a_zone_that_stops_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    // A change whose serial does not follow the zone, so its replay is refused.
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(90),
        serial_after: Serial::new(91),
        time: 400,
        command: command_digest(&id("nobody")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(file);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
}

/// A start whose publish fails records no base: the start runs no zone. The next start takes
/// it. Review found the base taken before the checks of the set and across the files, and
/// before the publish.
#[test]
fn a_start_that_does_not_publish_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let failed = manager.replay_and_publish(snapshot, |_| {
        // Any error, for a publish that fails.
        Err(super::super::CommandError::Moved { base: 0 })
    });
    assert!(failed.is_err());
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 3);
}

/// A file that a prune raised to the floor, whose replay then breaks a check across the files:
/// the start stops the zone after its replay, and the ledger keeps its base. Review found a
/// test that built the stops by hand, past the replay and the publish.
#[test]
fn a_raised_file_whose_replay_breaks_a_check_across_files_keeps_the_base() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        super::super::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    manager
        .submit_update(command("u0", add("a", 1)), 190)
        .unwrap();
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 195));
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager.submit_update(command("u1", delete), 200).unwrap();
    let journal_id = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let forward = super::super::tests::replace(
        "server.toml",
        "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
    );
    generation_of_files(&manager, "forward", forward, 280);
    drop(manager);
    pruned_by_hand(&dir, 1);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("across the files"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(
        manager.control.journal(journal_id).unwrap().unwrap().base,
        0
    );
}

/// A zone that the checks of the set or across the files stop, after its journal replayed,
/// keeps the base of the ledger, and a zone that runs takes the base of its file.
#[test]
fn a_zone_stopped_after_its_replay_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    let header = zone::journal::read(&bytes).unwrap().header;
    let mut replayed = Replayed {
        raised: vec![(example_test(), header)],
        stopped: vec![(example_test(), String::from("a check across the files"))],
        ..Replayed::default()
    };
    manager.record_raised(&replayed);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    replayed.stopped.clear();
    manager.record_raised(&replayed);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 3);
}

/// The same crash, with a command at `received` whose transaction the file holds past the
/// base: the recovery finds it there and finishes it, though the ledger is below the file.
#[test]
fn the_recovery_reads_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(&id("u5"), &origin(), "update", &["example-test"], 400)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(5),
        serial_after: Serial::new(6),
        time: 400,
        command: command_digest(&id("u5")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    let recovered = manager.recover(500).unwrap();
    assert_eq!(recovered.journaled, [id("u5")]);
    assert_eq!(
        manager.control.places_of(&id("u5")).unwrap(),
        [JournalPlace {
            journal,
            sequence: 5
        }]
    );
}

/// A zone with five updates, a checkpoint that marks its journal at 5, `after` generations
/// after it, and one update more. With eleven, the revisions from before the checkpoint are
/// gone, so every kept revision marks 5. The lock of the prune is made, as the server makes it
/// at its start. Gives the manager, what it serves, and the journal.
fn checkpointed_then(after: u64) -> (tempfile::TempDir, ConfigManager, Arc<Live>, [u8; 16]) {
    let (dir, manager, live) = serving();
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
        ("u5", "e", 5),
    ] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    generation(&manager, "note-0", note(), 310);
    for turn in 1..after {
        generation(
            &manager,
            &format!("note-{turn}"),
            super::super::tests::replace("notes/a.md", &format!("{turn}\n")),
            310 + i64::try_from(turn).unwrap(),
        );
    }
    manager
        .submit_update(command("u6", add("f", 6)), 400)
        .unwrap();
    let journal = manager.control.places_of(&id("u6")).unwrap()[0].journal;
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    (dir, manager, live, journal)
}

pub(in crate::command) fn due_for_a_prune()
-> (tempfile::TempDir, ConfigManager, Arc<Live>, [u8; 16]) {
    checkpointed_then(11)
}

/// The header base of the journal of `dir`, and its sequences.
fn journal_frames(dir: &tempfile::TempDir) -> (u64, Vec<u64>) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    (
        reading.header.base,
        reading
            .transactions
            .iter()
            .map(|(transaction, _)| transaction.sequence)
            .collect(),
    )
}

fn prune_with(manager: &ConfigManager, busy: bool) -> Option<super::super::Pruned> {
    super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager.run_one_due_prune(std::time::Instant::now(), busy);
    super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    ran.map(|(zone, outcome)| {
        assert_eq!(zone, example_test());
        outcome.unwrap()
    })
}

fn prune_now(manager: &ConfigManager) -> Option<super::super::Pruned> {
    prune_with(manager, false)
}

fn copy_of(dir: &tempfile::TempDir) -> std::path::PathBuf {
    journal(dir).with_file_name(crate::journal::rewrite::PRUNED)
}

fn records_version(manager: &ConfigManager) -> Option<String> {
    manager.zone_view()?.records_version(&example_test())
}

/// The prune drops the frames behind every kept revision. The ledger takes the new base, and
/// the head moves to the history of the new journal, with its base and the key of the cached
/// text bound. The version of the records moves once, and a start does not move it again. The
/// next update appends after the head, and a start serves every record.
#[test]
fn a_due_journal_is_pruned_behind_its_kept_revisions() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    // The octets of frames 1 to 5, which the prune drops, as the writer writes them.
    let dropped: usize = zone::journal::read(&std::fs::read(super::tests::journal(&dir)).unwrap())
        .unwrap()
        .transactions[..5]
        .iter()
        .map(|(transaction, _)| {
            let mut written = Vec::new();
            transaction.write(&mut written).unwrap();
            written.len()
        })
        .sum();
    let before = records_version(&manager).unwrap();
    let Some(super::super::Pruned::Done {
        base,
        frames,
        octets,
    }) = prune_now(&manager)
    else {
        panic!("a prune");
    };
    assert_eq!((base, frames), (5, 5));
    assert_eq!(octets, u64::try_from(dropped).unwrap());
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
    let Some(Head::At {
        place,
        history,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head at the journal");
    };
    assert_eq!((place.sequence, header_base), (6, 5));
    let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    assert_eq!(
        history,
        history_of(&zone::journal::outline(&bytes).unwrap())
    );
    assert_eq!(manager.kept_history(&example_test()), Some(history));
    let pruned = records_version(&manager).unwrap();
    assert_ne!(pruned, before, "a prune moves the version once");
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        records_version(&manager).unwrap(),
        pruned,
        "and a start does not"
    );
    manager
        .submit_update(command("u7", add("g", 7)), 500)
        .unwrap();
    for label in ["a", "e", "f", "g"] {
        assert!(serves(&live, label), "{label}");
    }
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
}

/// A kept revision from before the checkpoint anchors the zone at the base of its journal, so
/// the prune drops nothing while it is kept. Review found no test with a kept revision behind
/// the base.
#[test]
fn a_kept_revision_behind_the_base_holds_it() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    assert_eq!(prune_now(&manager), None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A revision whose row failed never ran, so its directory on the disk holds no base back.
#[test]
fn a_revision_that_never_ran_holds_no_base() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    // Every revision before the one of the checkpoint, read as failed.
    let marked: Vec<u64> = manager
        .generations
        .revisions()
        .iter()
        .copied()
        .filter(|revision| {
            manager
                .recorded_generation(*revision)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    !record
                        .journals
                        .iter()
                        .any(|marks| marks.zone == "example-test")
                })
        })
        .collect();
    assert!(!marked.is_empty());
    for revision in marked {
        let row = manager.control.by_revision(revision).unwrap().unwrap();
        manager
            .control
            .set_state(&row.id, CommandState::Failed, Some("a test"), 600)
            .unwrap();
    }
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6]));
}

/// After a prune, a rollback to the oldest kept revision takes its files, and the zone serves
/// them, without the update after that revision.
#[test]
fn a_rollback_to_the_oldest_kept_revision_works_after_a_prune() {
    let (_dir, manager, live, _journal) = due_for_a_prune();
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { .. })
    ));
    let oldest = manager.generations.revisions()[0];
    manager
        .submit(
            super::super::tests::command("back", Payload::Rollback { to: oldest }),
            700,
        )
        .unwrap();
    // The records of the oldest kept revision, and not the update after it.
    assert!(serves(&live, "e"));
    assert!(
        !serves(&live, "f"),
        "the rollback took the update after its revision away"
    );
}

/// An update that lands while the prune copies comes with the last step, so the pruned journal
/// holds it, and the head moves to it. No hold of the lock reads a journal whole.
#[test]
fn an_update_during_the_copy_comes_with_the_last_step() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    super::super::journal_prune::WHOLE_UNDER_LOCK.with(|count| count.set(0));
    crate::journal::rewrite::READ_UNDER_LOCK.with(|read| read.set(0));
    super::super::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|manager: &ConfigManager| {
            manager
                .submit_update(command("u7", add("g", 7)), 450)
                .unwrap();
        }));
    });
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        super::super::journal_prune::WHOLE_UNDER_LOCK.with(std::cell::Cell::get),
        0,
        "a hold of the lock read a journal whole"
    );
    // The last hold reads the frame of the update three times: the delta, its append and the
    // check of the append, and nothing more.
    let frame = {
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let mut written = Vec::new();
        reading
            .transactions
            .last()
            .unwrap()
            .0
            .write(&mut written)
            .unwrap();
        u64::try_from(written.len()).unwrap()
    };
    assert_eq!(
        crate::journal::rewrite::READ_UNDER_LOCK.with(std::cell::Cell::get),
        3 * frame
    );
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    manager
        .submit_update(command("u8", add("h", 8)), 500)
        .unwrap();
    assert!(serves(&live, "g") && serves(&live, "h"));
}

/// An update of the zone goes through while the copy of its journal runs: no lock that an
/// update takes is held around the copy. Review found a counter of whole reads that a lock
/// held around the copy alone would pass.
#[test]
fn an_update_goes_through_while_the_copy_runs() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    let copying = std::sync::Arc::new(std::sync::Barrier::new(2));
    let resume = std::sync::Arc::new(std::sync::Barrier::new(2));
    let (done, landed) = std::sync::mpsc::channel();
    let pruned = std::thread::scope(|scope| {
        let pruning = scope.spawn(|| {
            let (copying, resume) = (copying.clone(), resume.clone());
            crate::journal::rewrite::DURING_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    copying.wait();
                    resume.wait();
                }));
            });
            prune_now(&manager)
        });
        copying.wait();
        scope.spawn(|| {
            let sent = manager.submit_update(command("u7", add("g", 7)), 450);
            let _ = done.send(sent.is_ok());
        });
        let during = landed.recv_timeout(std::time::Duration::from_secs(20));
        resume.wait();
        let pruned = pruning.join().expect("the prune");
        (during, pruned)
    });
    assert_eq!(pruned.0, Ok(true), "the update waited for the copy");
    assert!(matches!(
        pruned.1,
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    assert!(serves(&live, "g"));
}

/// A journal cut below the end of the copy while it copies is a change under the copy: the
/// prune gives the copy up, and no copy is left.
#[test]
fn a_change_under_the_copy_gives_it_up() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    super::super::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &ConfigManager| {
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        }));
    });
    assert_eq!(prune_now(&manager), Some(super::super::Pruned::Changed));
    assert!(!copy_of(&dir).exists());
}

/// The warnings of the log under `f` that hold `text`, at the warn level and above.
fn warnings(text: &str, f: impl FnOnce()) -> usize {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, as `zones.rs` says, so a callsite that another
    // thread meets first still reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let log = String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    log.matches(text).count()
}

/// A head At on another journal than the one of the plan gives the copy no end to reach: the
/// plans leave the zone as unsettled, and no copy begins.
#[test]
fn a_head_on_another_journal_leaves_the_zone_unsettled() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let Some(Head::At {
        place,
        history,
        revision,
        header_base,
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    let elsewhere = state::JournalPlace {
        journal: [9; 16],
        ..place
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place: elsewhere,
            history,
            revision,
            header_base,
        },
    );
    assert!(manager.prune_leaves_for_tests(&example_test()));
    let made = || crate::journal::rewrite::MADE.with(std::cell::Cell::get);
    let before = made();
    assert_eq!(prune_now(&manager), None);
    assert_eq!(made(), before);
    assert!(!copy_of(&dir).exists());
}

/// A head at the end of its journal with another history than the file holds there does not
/// pass with time, so it lasts as damage at the end, as a damaged frame does.
#[test]
fn another_history_at_the_served_end_lasts_as_damage() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [1; 32],
            revision,
            header_base,
        },
    );
    let end = std::fs::metadata(journal(&dir)).unwrap().len();
    assert_eq!(
        prune_now(&manager),
        Some(super::super::Pruned::Damaged {
            offset: end,
            why: crate::journal::Lasting::OtherHistory,
        })
    );
    assert!(manager.prune_damaged_at(&example_test()).is_some());
    assert!(!copy_of(&dir).exists());
}

/// A journal with a damaged frame below the end that the zone serves is no change under the
/// copy: the prune says where, keeps every octet and no copy, and puts the zone behind the
/// zones with no damage. It does not copy the journal again within the hour while the file
/// holds the same journal and no fewer octets, and each copy that finds the damage warns: at
/// 0 s, not at 60 s or 3,599 s, again at 3,600 s, and again at once after the file shrinks.
#[test]
fn a_damaged_journal_waits_behind_and_is_read_once_an_hour() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let first = zone::journal::read(&bytes).unwrap().transactions[0]
        .0
        .clone();
    let mut written = Vec::new();
    first.write(&mut written).unwrap();
    // An octet of the fields of the second frame, behind its length and check.
    let second = zone::journal::Header::OCTETS + written.len();
    bytes[second + 12] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let at = std::time::Instant::now();
    let prune_at = |at: std::time::Instant| {
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        let ran = manager.run_one_due_prune(at, false);
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        ran.map(|(_, outcome)| outcome.unwrap())
    };
    let damaged = Some(super::super::Pruned::Damaged {
        offset: u64::try_from(second).unwrap(),
        why: crate::journal::Lasting::Frame(zone::journal::Damage::Checksum),
    });
    let made = || crate::journal::rewrite::MADE.with(std::cell::Cell::get);
    let text = "meets damage that lasts";
    let hour = std::time::Duration::from_secs(3600);
    for (later, copies, warned, found) in [
        (0, 1, 1, at),
        (60, 0, 0, at),
        (3599, 0, 0, at),
        (3600, 1, 1, at + hour),
    ] {
        let now = at + std::time::Duration::from_secs(later);
        let before = made();
        let mut ran = None;
        assert_eq!(warnings(text, || ran = prune_at(now)), warned, "{later}");
        assert_eq!(ran, damaged, "{later}");
        assert_eq!(made() - before, copies, "{later}");
        assert_eq!(
            manager.prune_damaged_at(&example_test()),
            Some(found),
            "{later}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(!copy_of(&dir).exists());
    // A file with fewer octets is read again at once.
    std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    let before = made();
    let mut ran = None;
    let now = at + hour + std::time::Duration::from_secs(1);
    assert_eq!(warnings(text, || ran = prune_at(now)), 1);
    assert_eq!((ran, made() - before), (damaged, 1));
}

/// Two zones due for a prune: `example.test` with a damaged second frame, and `other.test`,
/// each with five updates before a checkpoint, eleven generations, and one update after. The
/// prune of each drops five frames, where it reads.
fn two_zones_due_one_damaged() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
        ("u5", "e", 5),
    ] {
        manager
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    let address = |last: u8| [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    for (name, owner, last) in [
        ("o1", b"\x02h1", 11),
        ("o2", b"\x02h2", 12),
        ("o3", b"\x02h3", 13),
        ("o4", b"\x02h4", 14),
        ("o5", b"\x02h5", 15),
    ] {
        manager
            .submit_update(
                command_other(name, update_in(OTHER, &address(last), owner)),
                200,
            )
            .unwrap();
    }
    made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    made(manager.checkpoint(&other_test(), crate::command::tests::by_hand(), 301));
    generation(&manager, "note-0", note(), 310);
    for turn in 1..11_i64 {
        generation(
            &manager,
            &format!("note-{turn}"),
            super::super::tests::replace("notes/a.md", &format!("{turn}\n")),
            310 + turn,
        );
    }
    manager
        .submit_update(command("u6", add("f", 6)), 400)
        .unwrap();
    manager
        .submit_update(
            command_other("o6", update_in(OTHER, &address(16), b"\x02h6")),
            400,
        )
        .unwrap();
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let first = zone::journal::read(&bytes).unwrap().transactions[0]
        .0
        .clone();
    let mut written = Vec::new();
    first.write(&mut written).unwrap();
    bytes[zone::journal::Header::OCTETS + written.len() + 12] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    (dir, manager)
}

/// The order of the ticks over two due zones: the first tick takes `example.test`, first by
/// name, and finds its damage. The second takes `other.test`, which gives up its tick to a
/// stream of updates. The third takes `other.test` again, which gave up, before the damaged
/// zone, and prunes it. Review found the order held only by a test of `next`, with no tick that
/// reads the damage of a zone into it.
#[test]
fn a_tick_takes_a_zone_that_gave_up_before_a_damaged_one() {
    let (_dir, manager) = two_zones_due_one_damaged();
    let tick = |at: std::time::Instant, outrun: bool| {
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        super::super::journal_prune::OUTRUN.with(|outruns| outruns.set(outrun));
        let ran = manager.run_one_due_prune(at, false);
        super::super::journal_prune::OUTRUN.with(|outruns| outruns.set(false));
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        ran.map(|(zone, outcome)| (zone, outcome.unwrap()))
    };
    let at = std::time::Instant::now();
    let first = tick(at, true);
    assert!(
        matches!(
            &first,
            Some((zone, super::super::Pruned::Damaged { .. })) if *zone == example_test()
        ),
        "{first:?}"
    );
    let second = tick(at + std::time::Duration::from_secs(60), true);
    assert_eq!(second, Some((other_test(), super::super::Pruned::GaveUp)));
    assert_eq!(manager.prune_waiting(&other_test()), Some((at, true)));
    let third = tick(at + std::time::Duration::from_secs(120), false);
    assert!(
        matches!(
            &third,
            Some((zone, super::super::Pruned::Done { base: 5, .. })) if *zone == other_test()
        ),
        "{third:?}"
    );
    assert!(manager.prune_damaged_at(&example_test()).is_some());
}

/// A zone that owes the result of a change of records takes no prune, though its head is at its
/// journal: neither at the planning nor under the lock again after the copy. The journal keeps
/// every frame.
#[test]
fn a_zone_that_owes_a_result_takes_no_prune() {
    let (dir, manager, _live, _) = due_for_a_prune();
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { .. })
    ));
    let owe = |manager: &ConfigManager| {
        manager.owed.lock().unwrap().insert(
            Some(example_test()),
            crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
        );
    };
    owe(&manager);
    assert_eq!(prune_now(&manager), None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    manager.owed.lock().unwrap().clear();
    super::super::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(owe));
    });
    assert_eq!(prune_now(&manager), Some(super::super::Pruned::Changed));
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    manager.owed.lock().unwrap().clear();
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
}

/// The time at which the row of `key` settled, where it did.
fn settled_at(manager: &ConfigManager, key: &state::RecordKey) -> Option<i64> {
    match manager
        .control
        .stored_record_change(key, 9_999)
        .unwrap()
        .unwrap()
        .result()
    {
        state::RecordResult::Settled { at, .. } => Some(*at),
        state::RecordResult::Pending { .. } => None,
    }
}

/// The prune tries what a zone owes at its first lock, before the list of the zones: a result
/// that the ledger takes settles at the wall clock, and the journal is pruned.
#[test]
fn the_prune_tries_at_its_first_lock() {
    let (dir, manager, _live, _) = due_for_a_prune();
    manager.set_wall_clock_for_tests(|| 4242);
    let key = manager.owe_refused_change_for_tests(&example_test(), "k0");
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert!(manager.owed.lock().unwrap().is_empty());
    assert_eq!(settled_at(&manager, &key), Some(4242));
    assert_eq!(journal_frames(&dir).0, 5);
}

/// A result that the zone came to owe while the prune copied its journal is tried at the final
/// lock: one that the ledger takes settles at the wall clock and lets the prune go
/// on, and so does one whose row and command the audit took.
#[test]
fn the_prune_tries_again_at_its_final_lock() {
    for audited in [false, true] {
        let (dir, manager, _live, _) = due_for_a_prune();
        manager.set_wall_clock_for_tests(|| 4242);
        let key = std::rc::Rc::new(std::cell::RefCell::new(None));
        let owed_key = std::rc::Rc::clone(&key);
        super::super::journal_prune::AFTER_COPY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| match audited {
                true => {
                    let head = manager.head(&example_test()).unwrap();
                    manager.owe_audited_change_for_tests(&example_test(), head);
                }
                false => {
                    *owed_key.borrow_mut() =
                        Some(manager.owe_refused_change_for_tests(&example_test(), "k0"));
                }
            }));
        });
        assert!(
            matches!(
                prune_now(&manager),
                Some(super::super::Pruned::Done { base: 5, .. })
            ),
            "{audited}"
        );
        assert!(manager.owed.lock().unwrap().is_empty(), "{audited}");
        if let Some(key) = *key.borrow() {
            assert_eq!(settled_at(&manager, &key), Some(4242));
        }
        assert_eq!(journal_frames(&dir).0, 5, "{audited}");
    }
}

/// A zone that the try of the prune stops, as the ledger disagrees, is held stopped and left
/// with no read of its journal: the journal keeps every frame.
#[test]
fn the_prune_leaves_a_zone_that_its_try_stops() {
    let (dir, manager, _live, _) = due_for_a_prune();
    let key = manager.owe_refused_change_for_tests(&example_test(), "k0");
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
    let frames = journal_frames(&dir);
    super::super::journal_prune::PLANNED.with(|planned| planned.borrow_mut().clear());
    assert_eq!(prune_now(&manager), None);
    assert!(
        super::super::journal_prune::PLANNED
            .with(|planned| !planned.borrow().contains(&example_test())),
        "the journal of the stopped zone is not read"
    );
    assert!(
        manager
            .stopped
            .lock()
            .unwrap()
            .contains_key(&example_test())
    );
    assert!(manager.owed.lock().unwrap().is_empty());
    assert_eq!(journal_frames(&dir), frames);
}

/// A failed sync of the directory after the rename leaves the zone unsettled at the place of
/// its head, though the new file reads, so an update is refused as unsettled until the next
/// start. The ledger keeps its base. The start reads the file that the disk kept, and takes its
/// base.
#[test]
fn a_failed_sync_after_the_rename_holds_the_zone_until_the_start() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    crate::journal::rewrite::FAIL_AT
        .with(|fail| fail.set(Some(crate::journal::rewrite::Fail::SyncAfterRename)));
    assert_eq!(
        prune_now(&manager),
        Some(super::super::Pruned::Unsynced { base: 5 })
    );
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(
        manager.head(&example_test()),
        Some(Head::Unsettled { known: place })
    );
    let refused = manager
        .submit_update(command("u7", add("g", 7)), 500)
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("did not settle, and the zone takes no further update"),
        "{refused}"
    );
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "f"));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
}

/// 192.0.2.7, which frame 6 of [`due_for_a_prune`] adds once [`rewritten_journal`] wrote it
/// again.
fn seven() -> dns_proto::RData<'static> {
    dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7))
}

/// The octets of the journal at `path` with its last frame written again, whole and with its
/// own checksum, to add 192.0.2.7 in place of 192.0.2.6: the same length, another history.
fn rewritten_journal(path: &std::path::Path) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (last, _) = reading.transactions.last().unwrap();
    let mut before = Vec::new();
    last.write(&mut before).unwrap();
    let mut changed = last.clone();
    changed
        .added
        .iter_mut()
        .find(|added| matches!(added.record.rdata, dns_proto::RData::A(_)))
        .unwrap()
        .record
        .rdata = seven();
    let mut after = Vec::new();
    changed.write(&mut after).unwrap();
    assert_eq!(after.len(), before.len());
    assert_ne!(after, before);
    let mut octets = bytes[..bytes.len() - before.len()].to_vec();
    octets.extend_from_slice(&after);
    octets
}

/// The octets of the journal at `path` with a whole frame more after its last one, which no
/// writer of this process wrote.
fn appended_journal(path: &std::path::Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (last, _) = reading.transactions.last().unwrap();
    let mut next = last.clone();
    next.sequence += 1;
    next.write(&mut bytes).unwrap();
    bytes
}

/// Another file with `octets` under the name of `path`, as a process that restores or syncs
/// files puts one there.
fn swap_in(path: &std::path::Path, octets: &[u8]) {
    let next = path.with_extension("swap");
    std::fs::write(&next, octets).unwrap();
    std::fs::rename(&next, path).unwrap();
}

/// Whether `live` serves `f.example.test` at 192.0.2.7. A stopped zone holds no record.
fn holds_seven(live: &Live) -> bool {
    let name = dns_proto::Name::from_text("f.example.test").unwrap();
    live.load().zones.iter().any(|zone| {
        zone.holds()
            .any(|record| record.name == name && record.rdata == seven())
    })
}

/// After the rename, the prune checks that the journal is the copy that it read again before
/// the head moves. A journal that is another file with the same octets, another file whose
/// frame 6 is written again with a valid checksum, the same file cut to its header, or the same
/// file with another header stops the zone in this process, with its head unsettled at its
/// place and the cached bound where it was. The prune is done, and the ledger holds the new
/// base. The next generation keeps the zone stopped, and serves none of the octets of that
/// file. A head left unsettled alone let that generation serve them.
#[test]
fn a_renamed_journal_that_is_not_the_copy_stops_the_zone() {
    let other_file = |path: &std::path::Path| swap_in(path, &std::fs::read(path).unwrap());
    let rewritten = |path: &std::path::Path| swap_in(path, &rewritten_journal(path));
    let cut = |path: &std::path::Path| {
        let bytes = std::fs::read(path).unwrap();
        std::fs::write(path, &bytes[..zone::journal::Header::OCTETS]).unwrap();
    };
    let header = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[20] ^= 1;
        std::fs::write(path, bytes).unwrap();
    };
    for change in [rewritten, other_file, cut, header] {
        renamed_and_changed(Box::new(change), &crate::journal::rewrite::AFTER_RENAME);
    }
}

/// The check after the rename looks at the name last, with no link followed. A file of the same
/// octets renamed over the name after the check opened the copy, a file whose frame 6 is
/// written again with a valid checksum renamed so, and a link to a file of the same octets put
/// in place of the name, each stop the zone, though the open file is the copy and reads as it
/// should. The next generation serves none of the octets of that file. Review found the name
/// never looked at again after the open, and then a zone left to serve such a file after the
/// check found it.
#[cfg(unix)]
#[test]
fn a_name_that_changes_after_the_open_of_the_check_stops_the_zone() {
    let swapped = |path: &std::path::Path| swap_in(path, &std::fs::read(path).unwrap());
    let rewritten = |path: &std::path::Path| swap_in(path, &rewritten_journal(path));
    let linked = |path: &std::path::Path| {
        let target = path.with_extension("target");
        std::fs::copy(path, &target).unwrap();
        let link = path.with_extension("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        std::fs::rename(&link, path).unwrap();
    };
    for change in [rewritten, swapped, linked] {
        renamed_and_changed(
            Box::new(change),
            &crate::journal::rewrite::AFTER_RENAMED_OPEN,
        );
    }
}

/// A prune whose renamed journal `change` alters at the step of the check of it that `hook`
/// names.
fn renamed_and_changed(
    change: Box<dyn FnOnce(&std::path::Path)>,
    hook: &'static std::thread::LocalKey<
        std::cell::RefCell<Option<crate::journal::rewrite::OnFile>>,
    >,
) {
    let (dir, manager, live, journal) = due_for_a_prune();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    let kept = manager.kept_history(&example_test());
    hook.with(|hook| *hook.borrow_mut() = Some(change));
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        manager.head(&example_test()),
        Some(Head::Unsettled { known: place })
    );
    assert_eq!(manager.kept_history(&example_test()), kept);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
    assert!(!copy_of(&dir).exists());
    // A generation first: it serves none of the octets of that file.
    generation(
        &manager,
        "after",
        super::super::tests::replace("notes/a.md", "after\n"),
        510,
    );
    assert!(!holds_seven(&live));
    let Some(Some(reason)) = stop_of(&live) else {
        panic!("a stop");
    };
    assert!(
        reason.contains(
            "the journal differs from what this process wrote: the pruned journal is not the \
             copy that the prune read again"
        ),
        "{reason}"
    );
    let refused = manager
        .submit_update(command("u7", add("g", 7)), 500)
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("is stopped, and takes no update in this process"),
        "{refused}"
    );
}

/// A generation takes the head of a zone only where the journal holds what this process wrote.
/// After a prune, frame 6 written again with a valid checksum and the same length, so that it
/// adds `f.example.test` at 192.0.2.7, passes the check after the rename, written in place or
/// swapped in under the name, and so does a whole frame 7 appended. The next update reads the
/// journal whole and refuses it as lost. The next generation stops the zone, rather than serve
/// the file under a new head, and the head goes unsettled. A file with the same octets swapped
/// in, and no change at all, let the generation take its head. Review found the octets of
/// another writer served so, and no test of a longer file.
#[test]
fn a_generation_stops_a_zone_whose_journal_differs_from_its_head() {
    let history = "the journal differs from what this process wrote: the file holds another \
                   history up to transaction 6";
    let longer = "the journal differs from what this process wrote: the file ends at \
                  transaction 7, and this process wrote it up to transaction 6";
    for case in ["nothing", "same octets", "in place", "swapped", "appended"] {
        let (dir, manager, live, _journal) = due_for_a_prune();
        assert!(
            matches!(
                prune_now(&manager),
                Some(super::super::Pruned::Done { base: 5, .. })
            ),
            "{case}"
        );
        let Some(Head::At {
            place, revision, ..
        }) = manager.head(&example_test())
        else {
            panic!("{case}: a head");
        };
        let path = journal(&dir);
        let differs = match case {
            "nothing" => None,
            "same octets" => {
                swap_in(&path, &std::fs::read(&path).unwrap());
                None
            }
            "in place" => {
                std::fs::write(&path, rewritten_journal(&path)).unwrap();
                Some(history)
            }
            "swapped" => {
                swap_in(&path, &rewritten_journal(&path));
                Some(history)
            }
            _ => {
                std::fs::write(&path, appended_journal(&path)).unwrap();
                Some(longer)
            }
        };
        if differs.is_some() {
            let refused = manager
                .submit_update(command("u7", add("g", 7)), 500)
                .unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("is lost or differs from what is known of it"),
                "{case}: {refused}"
            );
        }
        generation(
            &manager,
            "after",
            super::super::tests::replace("notes/a.md", "after\n"),
            510,
        );
        assert!(!holds_seven(&live), "{case}");
        let Some(expected) = differs else {
            assert_eq!(stop_of(&live), Some(None), "{case}");
            assert!(serves(&live, "f"), "{case}");
            let Some(Head::At {
                place: now,
                revision: later,
                ..
            }) = manager.head(&example_test())
            else {
                panic!("{case}: a head");
            };
            assert_eq!(now, place, "{case}");
            assert!(later > revision, "{case}");
            continue;
        };
        let Some(Some(reason)) = stop_of(&live) else {
            panic!("{case}: a stop");
        };
        assert_eq!(reason, expected, "{case}");
        assert_eq!(
            manager.head(&example_test()),
            Some(Head::Unsettled { known: place }),
            "{case}"
        );
        let refused = manager
            .submit_update(command("u8", add("h", 8)), 520)
            .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("is stopped, and takes no update in this process"),
            "{case}: {refused}"
        );
    }
}

/// A zone that this process stops because its journal differs from what it wrote refuses each
/// later generation that changes it, with the reason of its stop, and stays stopped. The first
/// generation that finds the difference and changes the zone is refused, and stops it too. The
/// words say that this process stops the zone until a start reads the journal again, and never
/// what the next start does. That is true: with the journal kept, a start has no head, and
/// serves the journal as the disk holds it, frame 6 written again included.
#[test]
fn a_zone_stopped_for_a_journal_that_differs_refuses_each_change_of_it() {
    crate::command::hand_edit::uncheck_hand_edits();
    let words = "zone example-test changes, and this process stops it for its journal until \
                 a start of the server reads the journal again: the journal differs from \
                 what this process wrote: the file holds another history up to transaction 6";
    for first in ["note", "edit"] {
        let (dir, manager, live, _journal) = due_for_a_prune();
        assert!(
            matches!(
                prune_now(&manager),
                Some(super::super::Pruned::Done { base: 5, .. })
            ),
            "{first}"
        );
        let path = journal(&dir);
        std::fs::write(&path, rewritten_journal(&path)).unwrap();
        if first == "note" {
            generation(
                &manager,
                "note-first",
                super::super::tests::replace("notes/a.md", "after\n"),
                510,
            );
            assert!(matches!(stop_of(&live), Some(Some(_))), "{first}");
        }
        let records = dir.path().join("config/zones/example-test/records.zone");
        for turn in 0..2 {
            let text = std::fs::read_to_string(&records).unwrap();
            let edit = super::super::tests::replace(
                "zones/example-test/records.zone",
                &format!("{text}host{turn} IN A 192.0.2.80\n"),
            );
            let refused = manager
                .submit(
                    super::super::tests::command(&format!("edit-{turn}"), edit),
                    520 + turn,
                )
                .unwrap_err()
                .to_string();
            assert!(refused.contains(words), "{first} {turn}: {refused}");
            assert!(!refused.contains("next start"), "{first} {turn}: {refused}");
            assert!(
                matches!(stop_of(&live), Some(Some(_))),
                "{first} {turn}: the zone stays stopped"
            );
        }
        let refused = manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 540)
            .unwrap_err()
            .to_string();
        assert!(!refused.contains("next start"), "{first}: {refused}");
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{first}: {:?}",
            replayed.stopped
        );
        assert!(holds_seven(&live), "{first}");
    }
}

/// A published deletion takes the stop of a zone for a journal that differs, and its head, with
/// the zone. A zone made again under the id is another zone: it is not stopped, it serves its
/// files and not frame 6 written again, and a change of it goes through.
#[test]
fn a_zone_made_again_after_a_stop_for_its_journal_is_another_zone() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live, _journal) = due_for_a_prune();
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    let path = journal(&dir);
    std::fs::write(&path, rewritten_journal(&path)).unwrap();
    generation(
        &manager,
        "note-first",
        super::super::tests::replace("notes/a.md", "after\n"),
        510,
    );
    assert!(matches!(stop_of(&live), Some(Some(_))));
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        520,
    );
    assert_eq!(stop_of(&live), None);
    assert_eq!(manager.head(&example_test()), None);
    assert_eq!(manager.stopped_for_difference(&example_test()), None);
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]),
        530,
    );
    assert_eq!(stop_of(&live), Some(None));
    assert!(!holds_seven(&live));
    generation(
        &manager,
        "edit",
        super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        ),
        540,
    );
    assert_eq!(stop_of(&live), Some(None));
}

/// A copy that does not read back as the copy wrote it gives the prune up before the rename:
/// the journal, the ledger and the head stay as they were, and no copy is left. The first check
/// reads the copy whole: a flipped last octet, a copy cut by its last frame, and octets after
/// its end each fail it. The check under the lock reads the frame of the update that came
/// during the copy, and a flipped last octet there fails it.
#[test]
fn a_copy_that_does_not_read_back_gives_the_prune_up() {
    let flip = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(path, bytes).unwrap();
    };
    let short = |path: &std::path::Path| {
        let bytes = std::fs::read(path).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let (last, _) = reading.transactions.last().unwrap();
        let mut written = Vec::new();
        last.write(&mut written).unwrap();
        std::fs::write(path, &bytes[..bytes.len() - written.len()]).unwrap();
    };
    let after = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        bytes.extend_from_slice(&[0, 0, 0]);
        std::fs::write(path, bytes).unwrap();
    };
    let changes: [(usize, crate::journal::rewrite::OnFile, bool); 4] = [
        (0, Box::new(flip), false),
        (0, Box::new(short), false),
        (0, Box::new(after), false),
        (1, Box::new(flip), true),
    ];
    for (at, change, during) in changes {
        let (dir, manager, _live, journal) = due_for_a_prune();
        if during {
            super::super::journal_prune::AFTER_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|manager: &ConfigManager| {
                    manager
                        .submit_update(command("u7", add("g", 7)), 450)
                        .unwrap();
                }));
            });
        }
        crate::journal::rewrite::BEFORE_CHECK.with(|hook| *hook.borrow_mut() = Some((at, change)));
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        let ran = manager.run_one_due_prune(std::time::Instant::now(), false);
        super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        let Some((zone, Err(error))) = ran else {
            panic!("{at} {during}: a prune that fails: {ran:?}");
        };
        assert_eq!(zone, example_test());
        assert!(
            error.to_string().contains("read the copy of a prune again"),
            "{error}"
        );
        let frames: Vec<u64> = (1..=if during { 7 } else { 6 }).collect();
        assert_eq!(journal_frames(&dir), (0, frames), "{at} {during}");
        assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
        let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
            panic!("{at} {during}: a head");
        };
        assert_eq!(place.sequence, if during { 7 } else { 6 });
        assert!(!copy_of(&dir).exists(), "{at} {during}");
    }
}

/// A tail past the bound of the last step that lands while the copy is checked is not read
/// under the lock of the applier. The last hold measures it, lets the lock go, and the round
/// after copies it outside. No hold of the lock reads an octet of a frame. The tail is one
/// frame of 17 records of 65,535 octets, about 1.1 MiB, past the 1 MiB of the last step.
#[test]
fn a_tail_past_the_bound_is_not_read_under_the_lock() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    crate::journal::rewrite::BEFORE_CHECK.with(|hook| {
        *hook.borrow_mut() = Some((
            0,
            Box::new(move |_: &std::path::Path| {
                let mut bytes = std::fs::read(&path).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let mut large = reading.transactions.last().unwrap().0.clone();
                large.sequence += 1;
                let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
                let owner = dns_proto::Name::from_text("big.example.test").unwrap();
                large.added = Vec::new();
                large.removed = (0..17)
                    .map(|_| zone::journal::Removed {
                        record: dns_proto::Record::new(
                            owner.clone(),
                            dns_proto::Class::IN,
                            dns_proto::Ttl::new(300).unwrap(),
                            dns_proto::RData::Unknown(
                                dns_proto::UnknownRdata::new(
                                    dns_proto::RecordType::new(65_280),
                                    data,
                                )
                                .unwrap(),
                            ),
                        ),
                        how: zone::journal::Removal::Deleted,
                    })
                    .collect();
                let before = bytes.len();
                large.write(&mut bytes).unwrap();
                assert!(bytes.len() - before > 1024 * 1024);
                std::fs::write(&path, bytes).unwrap();
            }),
        ));
    });
    crate::journal::rewrite::READ_UNDER_LOCK.with(|read| read.set(0));
    let pruned = prune_now(&manager);
    let read = crate::journal::rewrite::READ_UNDER_LOCK.with(std::cell::Cell::get);
    assert!(
        matches!(pruned, Some(super::super::Pruned::Done { base: 5, .. })),
        "{pruned:?}"
    );
    assert_eq!(read, 0, "a hold of the lock read frames of the tail");
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
}

/// The first check of the copy reads it whole outside the lock of the applier: while it waits,
/// an update of another zone and one of the zone itself both go through, and the second comes
/// with the last step. No hold of the lock reads a journal or the copy whole.
#[test]
fn an_update_goes_through_while_the_copy_is_checked() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    add_other(&manager);
    let checking = std::sync::Arc::new(std::sync::Barrier::new(2));
    let resume = std::sync::Arc::new(std::sync::Barrier::new(2));
    let (done, landed) = std::sync::mpsc::channel();
    let pruned = std::thread::scope(|scope| {
        let pruning = scope.spawn(|| {
            let (checking, resume) = (checking.clone(), resume.clone());
            crate::journal::rewrite::BEFORE_CHECK.with(|hook| {
                *hook.borrow_mut() = Some((
                    0,
                    Box::new(move |_: &std::path::Path| {
                        checking.wait();
                        resume.wait();
                    }),
                ));
            });
            super::super::journal_prune::WHOLE_UNDER_LOCK.with(|count| count.set(0));
            let pruned = prune_now(&manager);
            let whole = super::super::journal_prune::WHOLE_UNDER_LOCK.with(std::cell::Cell::get);
            (pruned, whole)
        });
        checking.wait();
        scope.spawn(|| {
            let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 31];
            let other = manager.submit_update(
                command_other("o1", update_in(OTHER, &address, b"\x02h1")),
                460,
            );
            let own = manager.submit_update(command("u7", add("g", 7)), 460);
            let _ = done.send((other.is_ok(), own.is_ok()));
        });
        let during = landed.recv_timeout(std::time::Duration::from_secs(20));
        resume.wait();
        let pruned = pruning.join().expect("the prune");
        (during, pruned)
    });
    assert_eq!(pruned.0, Ok((true, true)), "an update waited for the check");
    assert!(matches!(
        pruned.1.0,
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        pruned.1.1, 0,
        "a hold of the lock read a journal or the copy whole"
    );
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    assert!(serves(&live, "g"));
    manager
        .submit_update(command("u8", add("h", 8)), 500)
        .unwrap();
    assert!(serves(&live, "h"));
}

/// A failed rename gives the copy up: the journal, the ledger and the head stay as they were,
/// and no copy is left. A ledger that does not take the new base after the rename leaves the
/// file pruned and the head moved, and the next start takes the base.
#[test]
fn a_failure_at_the_rename_or_the_ledger_keeps_each_part_whole() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    let head = manager.head(&example_test());
    crate::journal::rewrite::FAIL_AT
        .with(|fail| fail.set(Some(crate::journal::rewrite::Fail::Rename)));
    super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager.run_one_due_prune(std::time::Instant::now(), false);
    super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    let Some((_, Err(error))) = ran else {
        panic!("a rename that fails: {ran:?}");
    };
    assert!(
        error.to_string().contains("a step that fails for a test"),
        "{error}"
    );
    assert_eq!(
        crate::journal::rewrite::FAIL_AT.with(std::cell::Cell::get),
        None,
        "the rename took the failure"
    );
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    assert_eq!(manager.head(&example_test()), head);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    assert!(!copy_of(&dir).exists());

    super::super::journal_prune::RECORD_FAILS.with(|fails| fails.set(true));
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { header_base: 5, .. })
    ));
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
}

/// A backup that holds the lock of the prune, a ledger that does not read, and a file whose
/// base breaks the rule of the header base each leave the journal, the ledger and the head as
/// they are, with no copy.
#[test]
fn a_held_lock_an_unread_ledger_or_a_broken_base_prunes_nothing() {
    let (dir, manager, _live, id) = due_for_a_prune();
    let before = std::fs::read(journal(&dir)).unwrap();
    let head = manager.head(&example_test());
    let unchanged = |manager: &ConfigManager| {
        assert_eq!(std::fs::read(super::tests::journal(&dir)).unwrap(), before);
        assert_eq!(manager.control.journal(id).unwrap().unwrap().base, 0);
        assert_eq!(manager.head(&example_test()), head);
        assert!(!copy_of(&dir).exists());
    };
    let backup = state::prune_lock::PruneLock::share(&dir.path().join("state"))
        .unwrap()
        .expect("made");
    assert_eq!(prune_now(&manager), None);
    drop(backup);
    unchanged(&manager);
    super::super::journal_prune::LEDGER_FAILS.with(|fails| fails.set(true));
    let ran = prune_now(&manager);
    super::super::journal_prune::LEDGER_FAILS.with(|fails| fails.set(false));
    assert_eq!(ran, None);
    unchanged(&manager);
    // The same base as the ledger, with another checksum.
    header_changed(&dir, |header| header.base_checksum[0] ^= 1);
    let broken = std::fs::read(journal(&dir)).unwrap();
    assert_eq!(prune_now(&manager), None);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), broken);
    assert_eq!(manager.control.journal(id).unwrap().unwrap().base, 0);
}

/// A revision whose entry on the disk does not read stops the tick: its floor can hold the
/// base back. Here each revision from before the checkpoint holds it at 0, and none of them
/// reads. Review found the errors of the listing passed over, and then the hook of the test
/// failing before the listing.
#[test]
fn a_revision_that_does_not_read_stops_the_prune() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    let before: Vec<u64> = manager
        .generations
        .revisions()
        .into_iter()
        .filter(|revision| {
            manager
                .recorded_generation(*revision)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    !record
                        .journals
                        .iter()
                        .any(|marks| marks.zone == "example-test")
                })
        })
        .collect();
    let last = *before.last().expect("revisions before the checkpoint");
    for revision in &before {
        let row = manager.control.by_revision(*revision).unwrap().unwrap();
        assert_ne!(row.state, CommandState::Failed);
    }
    let hook = crate::generation::ListingHook::set(&crate::generation::FAIL_LISTING, last);
    let ran = prune_now(&manager);
    drop(hook);
    assert_eq!(ran, None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A zone keeps its place in the order of the prunes across a tick that a gate closes: the
/// moment it became due stays. Review found the order forgotten for a gate that closed once.
#[test]
fn a_closed_gate_keeps_the_place_of_a_due_zone() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    // Updates wait, so the due zone gives way, and the tick notes when it became due.
    assert_eq!(prune_with(&manager, true), None);
    let (since, gave_up) = manager.prune_waiting(&example_test()).unwrap();
    assert!(!gave_up);
    let pending = journal(&dir).with_file_name("pending.jnl");
    std::fs::write(&pending, b"").unwrap();
    assert_eq!(prune_with(&manager, true), None);
    assert_eq!(manager.prune_waiting(&example_test()), Some((since, false)));
    std::fs::remove_file(&pending).unwrap();
    assert_eq!(prune_with(&manager, true), None);
    assert_eq!(manager.prune_waiting(&example_test()), Some((since, false)));
    assert!(matches!(
        prune_now(&manager),
        Some(super::super::Pruned::Done { .. })
    ));
    assert_eq!(manager.prune_waiting(&example_test()), None);
}

/// The start deletes the copy of a prune in every directory of a zone, a zone that it stops
/// included, and never the `updates.jnl.new` of a replacement.
#[test]
fn the_start_deletes_the_copy_of_a_prune_in_every_zone() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    std::fs::write(copy_of(&dir), b"left by a crash").unwrap();
    let new = journal(&dir).with_file_name("updates.jnl.new");
    std::fs::write(&new, b"a replacement").unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(!copy_of(&dir).exists());
    assert!(new.exists());
}
