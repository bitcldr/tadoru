mod aging;
mod aging_chains;
mod apex_ns;
mod checkpoints;
mod convert;
mod cut_frames;
mod cuts;
mod expiry_key;
mod first_journal;
mod freezes;
mod hand_edits;
mod held_zones;
mod marks;
mod notes_chains;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod outline;
mod prunes;
mod recovery;
mod remakes;
mod room_of_set;
mod states_of_zones;
mod stops;
mod stub_patch;
mod stub_property;
mod stub_rollback;
mod thaws;

use super::*;
use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
use crate::command::zone_files::checkpoint::{
    CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS,
};
use crate::command::{CutDecision, Gone, JournalCommandError, RemakeDecision};
use crate::live::Live;
use dns_proto::Update;
use tadoru_core::{ChangeOrigin, Transport};
use tadoru_core::{Revision, UnixSeconds};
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
        crate::command::tests::replace("server.toml", server),
        crate::command::tests::replace(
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
    use crate::command::journal::record_change::{
        CallerId, IdempotencyKey, QuotaScope, RecordSubmission,
    };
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

/// An update that applied and is sent again after its zone was turned off gets the answer of
/// its row, and writes nothing new. A new update of that zone is refused.
#[cfg(debug_assertions)]
#[test]
fn an_update_sent_again_to_a_zone_turned_off_gets_its_answer() {
    let (dir, manager, _live) = serving();
    let first = command("u1", add_host());
    let done = manager.zones().submit_update(first.clone(), 200).unwrap();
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
    let again = manager
        .zones()
        .submit_update(first, 400)
        .expect("its first answer");
    assert_eq!(again, UpdateDone::Repeated);
    assert_eq!(transactions(&dir).len(), 1, "no new transaction");
    assert_eq!(
        manager.control.get(&id("u1")).unwrap(),
        row,
        "the row as it was"
    );
    let refused = manager
        .zones()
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
        .zones()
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
        .zones()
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
#[cfg(debug_assertions)]
#[test]
fn an_update_is_journaled_published_and_makes_no_revision() {
    let (dir, manager, live) = serving();
    assert!(!holds_new(&live));
    let done = manager
        .zones()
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
#[cfg(debug_assertions)]
#[test]
fn a_repeat_and_an_update_that_changes_nothing_write_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u1", add_host()), 210)
            .unwrap(),
        UpdateDone::Repeated
    );
    assert_eq!(
        manager
            .zones()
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
        .zones()
        .submit_update(command("u1", failing.clone()), 200)
        .expect_err("the prerequisite fails");
    assert_eq!(error.rcode(), Rcode::NXRRSET, "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.is_some());
    // A retry of a refused command gets the same code back.
    let again = manager
        .zones()
        .submit_update(command("u1", failing), 210)
        .expect_err("refused before");
    assert_eq!(again.rcode(), Rcode::NXRRSET, "{again}");
    // The same identifier with another update is another change, and is refused.
    let other = manager
        .zones()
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
    let error = manager
        .zones()
        .submit_update(other, 220)
        .expect_err("no such zone");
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
        .zones()
        .submit_update(command("add-zone", add_host()), 200)
        .expect_err("the identifier names a revision");
    assert!(matches!(
        error,
        UpdateFailed::Command(crate::command::CommandError::NotARevision { .. })
    ));

    let (_dir, bare) = crate::command::tests::manager();
    let error = bare
        .zones()
        .submit_update(command("u1", add_host()), 200)
        .expect_err("nothing is published");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
}

pub(in crate::command) fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test")
        .join(FILE)
}

#[cfg(debug_assertions)]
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
        .submit(crate::command::tests::command(name, payload), now)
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

/// Two changes in a row: the second appends after the first, from the serial it left.
#[cfg(debug_assertions)]
#[test]
fn two_updates_in_a_row_follow_each_other() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
}

/// A journal replaced by another one, with no transaction to compare, is refused: by the head
/// this process wrote where no generation marks the journal yet, and after a restart by the
/// marks of the running generation.
#[cfg(debug_assertions)]
#[test]
fn a_replaced_journal_is_refused() {
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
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
            .zones()
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another journal");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{marked}: {error}");
        assert!(transactions(&dir).is_empty(), "{marked}");
    }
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
            .zones()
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
                crate::command::tests::replace("zones/example-test/records.zone", &records)
            }
            _ => note(),
        };
        let error = manager
            .submit(crate::command::tests::command("change", payload), 300)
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

/// A write to the disk that fails leaves the row at `received` for the recovery by the command
/// id, and the zone takes no further update in this process. The next row says why. The switch
/// fails the write before it starts, so what this holds is the stop, not a frame left whole.
#[cfg(debug_assertions)]
#[test]
fn a_zone_whose_append_did_not_settle_takes_no_update() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u0", add("z", 9)), 150)
        .unwrap();
    zone_store::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    assert_eq!(error.rcode(), Rcode::SERVFAIL);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received, "left for the recovery");
    let next = manager
        .zones()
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
#[cfg(debug_assertions)]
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
                .zones()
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

/// A journal that the applier did not make keeps no first revision: an append to it records
/// none, so the next generation lists its zone rather than marks it.
#[cfg(debug_assertions)]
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
        .zones()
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

/// The revision of a checkpoint that was made.
fn made(checkpointed: Result<crate::command::Checkpointed, crate::CommandError>) -> crate::Applied {
    match checkpointed {
        Ok(crate::command::Checkpointed::Made(applied)) => applied,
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

/// The bound of the text of `example.test` as the live pointer serves it.
fn text_bound(live: &Live) -> u64 {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .text_bound()
}

/// The room of the set of the running revision, as the writers count it.
fn running_room(manager: &ConfigManager, live: &Live) -> u64 {
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    manager.locked_for_tests(|locked| locked.running_set(&record, true).unwrap())
}

/// A note file of `bytes` octets, for a generation of a known size.
fn sized_note(name: &str, bytes: usize) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("notes/{name}.md")),
        content: "x".repeat(bytes),
    }
}

/// The text of a refusal that is a refusal of the configuration.
fn invalid(refused: Result<impl std::fmt::Debug, CommandError>) -> String {
    match refused {
        Err(CommandError::Invalid(error)) => error.to_string(),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// How many times this thread warned that a rollback or a restore passes the room of the set.
fn room_warnings() -> usize {
    crate::command::zone_files::room::ROOM_WARNINGS.with(std::cell::Cell::get)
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
        .audit(UnixSeconds::new(0), 100_000)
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

/// Whether zone `example-test` is due for a checkpoint.
fn due(manager: &ConfigManager) -> bool {
    manager
        .checkpoints
        .lock()
        .unwrap()
        .due
        .contains_key(&example_test())
}

/// The moment `seconds` past `t0`, for a tick that a test drives by hand.
fn at(t0: std::time::Instant, seconds: i64) -> std::time::Instant {
    t0 + std::time::Duration::from_secs(u64::try_from(seconds).unwrap())
}

/// The update `u<n>` of `h<n>.example.test`.
fn update_n(manager: &ConfigManager, n: usize, now: i64) {
    manager
        .zones()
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
    use crate::command::JournalCount::Count;
    let (_dir, manager, _live) = serving();
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    let reads = || crate::command::zone_files::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    assert_eq!(count(), Some(Count(0)), "no journal yet");
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    assert_eq!(count(), Some(Count(3)));
    let before = reads();
    assert_eq!(count(), Some(Count(3)), "a sample with nothing moved");
    assert_eq!(reads(), before, "an idle sample reads no journal");
    manager
        .zones()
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
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-count"),
            operator(),
            320,
        )
        .unwrap();
    assert_eq!(count(), Some(Count(1)), "the freeze after its checkpoint");
    manager
        .zones()
        .thaw(
            &id,
            crate::command::tests::id("thaw-count"),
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
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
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
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    let reads = || crate::command::zone_files::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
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

/// An update carries the size of its zone to the next, so the records of the zone are counted
/// one by one once, for the first update.
#[test]
fn an_update_counts_the_records_of_its_zone_once() {
    let (_dir, manager, _live) = serving();
    crate::command::zone_files::checkpoint::RECORD_COUNTS.with(|counts| counts.set(0));
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert_eq!(
        crate::command::zone_files::checkpoint::RECORD_COUNTS.with(std::cell::Cell::get),
        1
    );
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
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(&example_test(), id("freeze-1"), operator(), 300)
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    (dir, manager, live, frozen)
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
fn thaw_crashing(manager: ConfigManager, at: crate::command::CrashBefore) {
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let thawed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.zones().thaw(
            &example_test(),
            id("thaw-1"),
            operator(),
            400,
            crate::ThawSerial::Bump,
        )
    }));
    assert!(thawed.is_err(), "the crash at {at:?} came: {thawed:?}");
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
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
            .zones()
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        let serial = example_served(&live).soa().serial;
        let edit = records_at(serial.value(), "new IN A 192.0.2.9\n");
        std::fs::write(root_records(&dir), edit).unwrap();
        (dir, manager, live, serial)
    };
    let bump = |manager: &ConfigManager| {
        manager
            .zones()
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
        .zones()
        .freeze(&inc, id("freeze-inc"), operator(), 200)
        .unwrap();
    std::fs::write(
        dir.path().join("config/zones/inc-test/extra.zone"),
        "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
    )
    .unwrap();
    let error = manager
        .zones()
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
        .submit(crate::command::tests::command(name, payload), 400)
        .expect_err("the hand edit is refused");
    assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
    error.to_string()
}

/// A file of a zone, by its directory and its name.
fn zone_file(zone: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{zone}/{name}"))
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
        crate::command::tests::replace(
            "zones/static-test/records.zone",
            &format!("{records}host IN A 192.0.2.85\n"),
        ),
        310,
    );
    made
}

/// `submit_on` answers a repeat that the ledger holds before it looks at its base, records
/// nothing where its base moved, and applies where its base runs.
#[test]
fn submit_on_answers_a_repeat_first_and_records_nothing_where_its_base_moved() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let command = crate::command::tests::command("on-base", note());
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

impl crate::command::UpdatesWaiting for Queue {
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

/// `refuse_on` records a refused key once, where its base runs, and that command never applies
/// later. A base that moved records nothing. A request without a key records nothing. A stale
/// `If-Match` is the answer, and a key records it as the refusal.
#[test]
fn refuse_on_records_a_refused_key_once_and_it_never_applies() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let rows = || manager.audit(0, 1000).unwrap().len();
    let command = crate::command::tests::command("off-base", note());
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
            Some(&crate::command::tests::against(&manager, base - 1)),
            "no zone x",
            base,
            360,
        )
        .expect_err("a stale If-Match");
    assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
    assert_eq!(rows(), recorded);
    let keyed = crate::command::tests::command("off-stale", note());
    let stale = manager
        .refuse_on(
            Some(&keyed),
            None,
            Some(&crate::command::tests::against(&manager, base - 1)),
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

/// A path that leaves the directory of a zone, such as `zones/<id>/..`, names no file of the
/// zone, so the check reads no journal for it, and the check of the files refuses the path.
#[test]
fn a_path_out_of_a_zone_reads_no_journal() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    // A fresh process, which reads a journal for each zone that a command edits.
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let revision = manager.generations.current().unwrap();
    let files = manager.files_of(revision.unwrap()).unwrap();
    let reads = crate::command::JOURNAL_READS.with(std::cell::Cell::get);
    let escape = crate::command::tests::replace("zones/example-test/..", "x\n");
    manager.check_frozen(&escape, revision, &files).unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads
    );
    // The same check of a file of the zone reads its journal.
    let edit = crate::command::tests::replace("zones/example-test/records.zone", "x\n");
    manager.check_frozen(&edit, revision, &files).unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads + 1
    );
    // The command is refused for its path.
    let error = manager
        .submit(crate::command::tests::command("escape", escape), 300)
        .expect_err("the path is refused");
    assert!(!error.to_string().contains("frozen"), "{error}");
}

/// The manager of `dir` opened again as a start opens it: recovered, with what the recovery
/// did, then replayed and published.
fn started(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>, crate::command::Recovered) {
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
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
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

/// An empty journal of zone `example-test` that the ledger records in place, as an earlier
/// start left it, then gone from the disk. The next start serves the files of the zone. Gives
/// the id of the journal that went.
#[cfg(debug_assertions)]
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
        .record_journal(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            Revision::new(revision),
        )
        .unwrap();
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager.control.record_in_place(header.id.octets()).unwrap();
    std::fs::remove_file(journal(dir)).unwrap();
    header.id
}

/// A generation that takes away the update policy of `example.test`.
fn without_policy(manager: &ConfigManager, now: i64) {
    generation(
        manager,
        "no-policy",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        now,
    );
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
    assert!(crate::command::zone_files::checkpoint::policy_removed(&before, &after).is_empty());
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
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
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

/// 2026-10-16 12:00:00 UTC, in seconds since 1970.
const NOON: i64 = 1_792_152_000;

/// A generation whose `server.toml` names `scheme` in `[zones]`.
fn scheme(manager: &ConfigManager, name: &str, scheme: &str, now: i64) {
    let text = format!("[zones]\nserial = \"{scheme}\"\n");
    generation(
        manager,
        name,
        crate::command::tests::replace("server.toml", &text),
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
#[cfg(debug_assertions)]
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
            .zones()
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
#[cfg(debug_assertions)]
#[test]
fn an_update_applied_after_the_list_narrowed_is_refused() {
    let zone_list = |list: &str| {
        crate::command::tests::replace(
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
            .zones()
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
            .zones()
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2)], "{name}");
    }
}

/// The `serial` of the zone's `zone.toml` wins over `[zones]`: under a table of `date`, a zone
/// of `increment` adds one, and a zone of `date` under a table of `increment` writes the day.
/// A second update keeps the scheme of the zone, which the zone after an update carries.
#[cfg(debug_assertions)]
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
        crate::command::tests::replace("zones/example-test/zone.toml", &with_serial("increment")),
        150,
    );
    for (name, label) in [("u1", "a"), ("u2", "b")] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), NOON)
            .unwrap();
    }
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);

    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "zone",
        crate::command::tests::replace("zones/example-test/zone.toml", &with_serial("date")),
        150,
    );
    for (name, label, now) in [("u1", "a", NOON), ("u2", "b", NOON + 60)] {
        manager
            .zones()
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
#[cfg(debug_assertions)]
#[test]
fn a_new_scheme_counts_from_the_next_update() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    scheme(&manager, "unixtime", "unixtime", 250);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), NOON)
        .unwrap();
    scheme(&manager, "date", "date", NOON + 10);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert_eq!(served_serial(&live), 1_792_152_000, "the serial recorded");
    manager
        .zones()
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
#[cfg(debug_assertions)]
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
        .zones()
        .submit_update_while(command("u1", add("a", 1)), 200, &wanted, &clock)
        .unwrap();
    assert_eq!(*asked.borrow(), ["wanted", "wanted", "clock"]);
    assert_eq!(transactions(&dir), [(1, 1, 1_792_152_000)]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(
        (row.received_at, row.finished_at),
        (UnixSeconds::new(200), Some(UnixSeconds::new(200)))
    );

    let dropped =
        manager
            .zones()
            .submit_update_while(command("u2", add("b", 2)), 300, &|| false, &clock);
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

/// A zone whose marked journal was made again as a remake: the first update makes journal 1,
/// a generation marks it, and the ledger records a remake of it. `write` puts the file of the
/// remake in place. Gives the id of the remake and the ledger.
fn remade(
    in_place: bool,
    write: impl FnOnce(&std::path::Path, &Header, &[u8]),
) -> (tempfile::TempDir, [u8; 16], state::ControlStore) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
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
            Revision::new(revision),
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

/// The marks of the zone in the running generation, and whether it lists the zone.
fn running_record(manager: &ConfigManager) -> (Vec<crate::generation::ZoneMarks>, Vec<String>) {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    (record.journals, record.unmarked)
}

/// The manager of a journal command: the root opened with no server and no start.
fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap()
}

/// A marked zone: an update makes journal 1, and a generation marks it. Gives its id.
fn marked() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    (dir, first)
}

/// The reading of the start of zone `example-test`, as `decide_remake` runs it.
fn reading_of(manager: &ConfigManager) -> Result<OneReplay, Stop> {
    let revision = manager.generations.current().unwrap().unwrap();
    let snapshot = crate::command::tests::served_of(manager, revision);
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

/// A remake of a lost marked journal: decided and made with the server stopped, as the command
/// runs it. `last` stops after that step, as a crash would. Gives the decision.
fn remake_lost(dir: &tempfile::TempDir, name: &str, last: u8) -> RemakeDecision {
    let manager = stopped(dir);
    let decided = manager.stopped().decide_remake(&example_test()).unwrap();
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
            now: UnixSeconds::new(500),
        };
        manager.make_remake_through(remake, &command, last).unwrap();
    }
    decided
}

/// A marked zone whose journal holds transactions 1 to 3, marked at 0 and 3, with what `case`
/// leaves of its file: the last frame `damaged`, the last frame `short`, or the file whole.
/// Gives the id of the journal.
fn three(case: &str) -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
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
            .zones()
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

/// A cut of zone `example-test` at `at`, or at its default point, decided and made with the
/// server stopped, as the command runs it. `last` stops after that step, as a crash would.
/// Gives the decision.
fn cut_at(dir: &tempfile::TempDir, at: Option<u64>, name: &str, last: u8) -> CutDecision {
    let manager = stopped(dir);
    let decided = manager.stopped().decide_cut(&example_test(), at).unwrap();
    if let CutDecision::Cut(cut) = &decided {
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = id(name);
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            summary: "zone journal cut example-test",
            now: UnixSeconds::new(500),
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

/// `recovered` runs the recovery of a start over the state root of `dir`, with no server.
fn recovered(dir: &tempfile::TempDir) -> crate::command::Recovered {
    stopped(dir).recover(190).unwrap()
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
                .zones()
                .submit_update(command_other("o1", delete), 200)
                .unwrap();
            let address = update_in(OTHER, &address_record(25), b"\x04mail");
            manager
                .zones()
                .submit_update(command_other("o2", address), 201)
                .unwrap();
        }
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
        let outcome = manager.submit(crate::command::tests::command("mx", edit), 300);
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
        .zones()
        .submit_update(command_other("o1", delete), 200)
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    damage_other(&dir);
    dir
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
            .zones()
            .submit_update(command_other(name, more), 200)
            .unwrap();
    }
    drop(manager);
    damage_other(dir);
}

/// The A record 192.0.2.`last`, from its type on.
fn address_record(last: u8) -> [u8; 14] {
    [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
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
        manager.zones().submit_update(command, 200)
    }));
    assert!(first.is_err(), "the hook panicked");
    assert!(matches!(manager.head(&zone), Some(Head::Unsettled { .. })));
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
        manager.zones().submit_update(command, now).unwrap();
        forwards.push_str(&format!(
            "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
        ));
    }
    generation_of_files(
        manager,
        "forward",
        crate::command::tests::replace("server.toml", &forwards),
        260,
    );
}

/// A start over `dir` in the order of `restarted`, with the settings of `server` in place of
/// those of the generation. No generation holds a set that its check refuses, so a test of what
/// the start itself checks builds that set here.
fn started_with_server(
    dir: &tempfile::TempDir,
    server: &str,
) -> (Arc<Live>, Result<Replayed, crate::command::CommandError>) {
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
    let replayed = manager.zones().replay_and_publish(snapshot, |snapshot| {
        live.publish(snapshot);
        Ok::<(), crate::command::CommandError>(())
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

/// A `[[forward]]` at `iot.example.test`, a name inside `example.test` without a cut.
const FORWARD: &str = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";

/// An update of `example.test` that adds a cut at `iot`, then a generation with [`FORWARD`].
fn forward_at_added_cut(manager: &ConfigManager) {
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .zones()
        .submit_update(command("cut", update(&cut, b"\x03iot")), 200)
        .unwrap();
    let forward = crate::command::tests::replace("server.toml", FORWARD);
    generation(manager, "forward", forward, 260);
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
        .record(
            &id("staged"),
            &ChangeOrigin::Filesystem,
            "an edit",
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a new identifier");
    };
    let staged = manager
        .generations
        .stage_with_marks(revision.value(), Some(parent), files, Vec::new(), marks)
        .unwrap();
    let bytes = staged.generation().to_bytes().unwrap();
    drop(staged);
    manager.control.stage_again_for_tests(&id("staged"), &bytes);
    revision.value()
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
        let outcome = manager.zones().replay_and_publish(unserved, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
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
        .zones()
        .submit_update(command_other("o1", delete), 200)
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), 201)
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    let with_mx = manager.generations.current().unwrap().unwrap();
    generation(&manager, "note", note(), 310);
    let before = manager.generations.current().unwrap().unwrap();
    let rollback = crate::command::tests::command("back", Payload::Rollback { to: with_mx });
    let error = manager
        .submit(rollback, 320)
        .expect_err("the rollback lists other.test");
    assert!(error.to_string().contains("is an alias"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), Some(before));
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
        .zones()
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
    let toml = crate::command::tests::replace("server.toml", "# refused\n");
    let error = manager
        .submit(crate::command::tests::command("refused", toml), 305)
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
        let policy = crate::command::tests::replace("zones/example-test/zone.toml", &policy_meta());
        generation(&manager, "policy", policy, 150);
        let running = manager.generations.current().unwrap().unwrap();
        rewrite_zone_toml(&manager, running);
        if live {
            let back = Payload::Rollback { to: before };
            manager
                .submit(crate::command::tests::command("back", back), 160)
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
                .zones()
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
    let toml = crate::command::tests::replace("server.toml", "# no forward\n");
    generation(&manager, "no-forward", toml, 270);
    let error = manager
        .submit(
            crate::command::tests::command("back", Payload::Rollback { to }),
            280,
        )
        .expect_err("the files of the zone hold no cut");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
}

/// An empty journal that no revision marks needs no first revision in the ledger: the zone
/// replays nothing, serves its files, and takes the next update on that journal.
#[cfg(debug_assertions)]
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
        .zones()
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
        crate::command::tests::replace(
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
        .zones()
        .submit_update(command("e1", update(&delete_alias(), b"\x04mail")), 200)
        .unwrap();
    manager
        .zones()
        .submit_update(command("e2", update(&address(25), b"\x04mail")), 201)
        .unwrap();
    let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
    manager
        .zones()
        .submit_update(command_other("o1", mx), 202)
        .unwrap();
    let alias = update_in(OTHER, &delete_alias(), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", alias), 203)
        .unwrap();
    let other_address = update_in(OTHER, &address(26), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o3", other_address), 204)
        .unwrap();
    manager
        .zones()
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
        .zones()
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
        .zones()
        .submit_update(command_in("fourth", "f2", k2), 300)
        .unwrap();
    assert!(holds_name(&live, "k.fourth.test") && holds_name(&live, "k2.fourth.test"));
}

/// Two updates, then one octet flipped inside the second frame, so the start finds the journal
/// damaged.
fn damaged_journal() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .zones()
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

/// A journal of `example.test` made by hand, with no row in the ledger.
#[cfg(debug_assertions)]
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

/// After a generation checked against its files alone, the zone served lacks the journal. So
/// an update that would change nothing there and a prerequisite that would fail there are
/// refused, not answered.
#[cfg(debug_assertions)]
#[test]
fn nothing_is_decided_against_a_zone_that_lacks_its_journal() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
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
            .zones()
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

/// A zone listed as unmarked is refused even where its journal holds no transaction, because
/// the list says nothing binds the journal to the files until a task clears the entry.
#[cfg(debug_assertions)]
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
        .zones()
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
        .zones()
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
        .zones()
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
        crate::command::tests::replace("zones/example-test/records.zone", &records),
        150,
    );
    let before = live.load().zones.clone();
    // c7.example.test CNAME c8.example.test.
    let mut rest = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
    rest.extend_from_slice(b"\x02c8\x07example\x04test\x00");
    let error = manager
        .zones()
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
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    generation(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        160,
    );
    // Delete the NS set at iot.example.test: class ANY, type NS, no data.
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    let error = manager
        .zones()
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
            .submit(crate::command::tests::command(name, payload), 200)
            .expect_err("an update is not a change of the configuration");
        assert!(
            matches!(error, crate::command::CommandError::Invalid(_)),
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
        .zones()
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
    let outcome = manager.zones().submit_update(first.clone(), 200);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let second = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
    let outcome = manager.zones().submit_update(second, 210);
    assert_eq!(outcome.unwrap(), UpdateDone::Unchanged);
    let outcome = manager.zones().submit_update(first, 220);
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
        let edit = crate::command::tests::replace("zones/example-test/zone.toml", &zone_toml);
        generation(&manager, "rules", edit, 150);
        let outcome = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), 200);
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
        let edit = crate::command::tests::replace("zones/example-test/zone.toml", rules);
        generation(&manager, "rules", edit, 150);
        let outcome = manager
            .zones()
            .submit_update(command("a1", add("n", 1)), 200);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        if txt_first {
            let second = std::net::IpAddr::from([192, 0, 2, 2]);
            let txt = sent_by(command("t1", txt.clone()), second, Transport::Tcp);
            assert_eq!(
                manager.zones().submit_update(txt, 210).unwrap(),
                UpdateDone::Applied
            );
        }
        let outcome = manager
            .zones()
            .submit_update(command("d1", delete.clone()), 220);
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
        .zones()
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
        manager
            .zones()
            .submit_update(over("u1", Transport::Udp), 200)
    ));
    assert!(refused(
        manager
            .zones()
            .submit_update(over("h1", Transport::Https), 200)
    ));
    let udp = format!("{ZONE_META}udp = true\n");
    let edit = crate::command::tests::replace("zones/example-test/zone.toml", &udp);
    generation(&manager, "udp", edit, 250);
    let outcome = manager
        .zones()
        .submit_update(over("u2", Transport::Udp), 300);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(refused(
        manager
            .zones()
            .submit_update(over("h2", Transport::Https), 300)
    ));
    assert!(refused(
        manager
            .zones()
            .submit_update(over("h3", Transport::Http3), 300)
    ));
}

/// The transport tells a reused id apart, and the sender does not. The derived ids of one
/// update from two senders, or over two transports, differ, because `hash_payload` reads both.
/// The row keeps no sender, not even in its digest, so an id reused over another transport is
/// another change, and one reused by another sender over the same transport is answered as the
/// repeat it reads as. An update id is random and made by the server, so no sender reuses one.
#[test]
fn a_reused_id_is_told_apart_by_its_transport_not_its_sender() {
    let base = command("x", add("a", 1));
    let derived = |command: &Command| crate::command::command_id("api", &command.payload, 3);
    let other = sent_by(base.clone(), stranger(), Transport::Tcp);
    let tls = sent_by(base.clone(), sender(), Transport::Tls);
    assert_ne!(derived(&base), derived(&other));
    assert_ne!(derived(&base), derived(&tls));
    let (_dir, manager, _live) = serving();
    assert_eq!(
        manager.zones().submit_update(base, 200).unwrap(),
        UpdateDone::Applied
    );
    let error = manager
        .zones()
        .submit_update(tls, 210)
        .expect_err("another change");
    assert!(error.to_string().contains("another change"), "{error}");
    let outcome = manager.zones().submit_update(other, 220);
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

/// An update is asked whether it is still wanted under the lock of the applier, before
/// anything is read or made for it. The journal of `example.test` is missing and not lost, so
/// the next update would make it again. Each ask holds that the lock is held then. An
/// update that nobody wants at the first ask leaves no journal made again, no row and no
/// transaction. The control: a wanted update makes the journal again and applies.
#[cfg(debug_assertions)]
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
            .record_journal(
                header.id.octets(),
                "example-test",
                0,
                [0; 32],
                Revision::new(revision),
            )
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, _live, _replayed) = restarted(&dir);
        let asked = || {
            assert!(manager.applier.held_for_tests(), "asked under the lock");
            wanted
        };
        let outcome =
            manager
                .zones()
                .submit_update_while(command("u1", add("a", 1)), 300, &asked, &|| 300);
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
        assert!(manager.applier.held_for_tests(), "asked under the lock");
        asked.fetch_add(1, Ordering::SeqCst) == 0
    };
    let outcome =
        manager
            .zones()
            .submit_update_while(command("u1", add("a", 1)), 200, &wanted, &|| 200);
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
    let outcome =
        manager
            .zones()
            .submit_update_while(command("u1", add("a", 1)), 200, &|| false, &|| 200);
    assert!(
        matches!(outcome, Err(UpdateFailed::Abandoned)),
        "{outcome:?}"
    );
    assert!(manager.control.get(&id("u1")).unwrap().is_none());
    assert!(!journal(&dir).exists());
    let outcome =
        manager
            .zones()
            .submit_update_while(command("u2", add("a", 1)), 210, &|| true, &|| 210);
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// An identifier names one change: reused for another zone, it is refused.
#[test]
fn a_reused_identifier_for_another_zone_is_refused() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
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
        .zones()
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
        crate::command::command_id("api", &one, 3),
        crate::command::command_id("api", &two, 3)
    );
    assert_ne!(
        crate::command::command_id_for_key("api", "key", &one),
        crate::command::command_id_for_key("api", "key", &two)
    );
    assert_eq!(
        crate::command::command_id("api", &one, 3),
        crate::command::command_id("api", &command("y", add("a", 1)).payload, 3)
    );
}

/// A clock before 1970 is a failure of the server, and writes nothing.
#[test]
fn a_clock_before_1970_is_refused() {
    let (dir, manager, _live) = serving();
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), -5)
        .expect_err("the clock is wrong");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(!journal(&dir).exists());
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
#[cfg(debug_assertions)]
#[test]
fn a_frame_replaced_at_the_same_sequence_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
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
        .zones()
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another frame at sequence 1");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(transactions(&dir).len(), 1);
}

/// A header with the id and the base that the marks name, but another base checksum, is
/// another journal.
#[cfg(debug_assertions)]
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
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("another base checksum");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(transactions(&dir).is_empty());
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
    let states = manager
        .zones()
        .zone_states(&manager.live().unwrap().snapshot());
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

/// A valid frame replaced before the last one, with the last one kept, changes the digest of
/// the whole journal, so the next update is refused as lost.
#[cfg(debug_assertions)]
#[test]
fn an_earlier_frame_replaced_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    manager
        .zones()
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
        .zones()
        .submit_update(command("u3", add("c", 3)), 300)
        .expect_err("frame 1 is another frame");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 2);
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
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    armed.store(true, Ordering::SeqCst);
    let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command(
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
        .zones()
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("the zone served lacks its journal");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(!journal(&dir).exists(), "no journal was made");
}

/// A journal of zone `example-test` under `dir` with one transaction that names `command`.
#[cfg(debug_assertions)]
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

fn origin() -> tadoru_core::ChangeOrigin {
    ChangeOrigin::DynamicUpdate {
        zone: "example-test".into(),
    }
}

/// An append whose write fails and one whose sync fails each say which failed, and each
/// leaves the zone unsettled with SERVFAIL, as before.
#[cfg(debug_assertions)]
#[test]
fn an_append_names_its_write_or_its_sync() {
    for (hook, words) in [
        (
            &zone_store::journal::FAIL_NEXT_APPEND,
            "could not write a transaction",
        ),
        (
            &zone_store::journal::FAIL_NEXT_SYNC,
            "could not sync a transaction",
        ),
    ] {
        let (_dir, manager, _live) = serving();
        hook.with(|fail| fail.set(true));
        let error = manager
            .zones()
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
#[cfg(debug_assertions)]
#[test]
fn an_append_names_its_place_and_its_stage() {
    let (dir, manager, live) = serving();
    manager
        .zones()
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
        (&zone_store::journal::FAIL_NEXT_APPEND, AppendStage::Write),
        (&zone_store::journal::FAIL_NEXT_SYNC, AppendStage::Sync),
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

fn wanted(names: &[&str]) -> std::collections::HashSet<[u8; 16]> {
    names.iter().map(|name| command_digest(&id(name))).collect()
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
        .record_without_revision(
            &id("u2"),
            &origin(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("add-zone"), b"not a generation");
    manager
        .control
        .set_state(
            &id("add-zone"),
            CommandState::Activated,
            None,
            UnixSeconds::new(160),
        )
        .unwrap();
    assert!(manager.recover(200).is_err());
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
        let (took, done) = timed(|| self.manager.zones().submit_update(command, now));
        assert_eq!(done.expect("an update"), UpdateDone::Applied);
        took
    }

    /// Hold that the journal of `zone0` has `total` transactions, and `after_base` of them after
    /// the base that the live revision records for it, so a phase runs on the journal that its
    /// label names.
    #[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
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
                let (took, done) = timed(|| million.manager.zones().submit_update(command, now));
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
            .zones()
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(
        manager
            .zones()
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300),
    );
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), 310)
        .unwrap();
    let journal = manager.control.places_of(&id("u4")).unwrap()[0].journal;
    drop(manager);
    pruned_by_hand(&dir, 3);
    (dir, journal)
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
            .zones()
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(
        manager
            .zones()
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300),
    );
    manager
        .zones()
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
        .record_without_revision(
            &id("u5"),
            &origin(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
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
            .zones()
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .zones()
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
        .record_without_revision(
            &id("u3"),
            &origin(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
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
    let ledger = [zone_store::journal::chain::Recorded {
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
            .zones()
            .submit_update(command(name, add(label, last)), 200)
            .unwrap();
    }
    made(
        manager
            .zones()
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300),
    );
    generation(&manager, "note-0", note(), 310);
    for turn in 1..after {
        generation(
            &manager,
            &format!("note-{turn}"),
            crate::command::tests::replace("notes/a.md", &format!("{turn}\n")),
            310 + i64::try_from(turn).unwrap(),
        );
    }
    manager
        .zones()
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

fn prune_with(manager: &ConfigManager, busy: bool) -> Option<crate::command::Pruned> {
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), busy);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    ran.map(|(zone, outcome)| {
        assert_eq!(zone, example_test());
        outcome.unwrap()
    })
}

fn prune_now(manager: &ConfigManager) -> Option<crate::command::Pruned> {
    prune_with(manager, false)
}

fn copy_of(dir: &tempfile::TempDir) -> std::path::PathBuf {
    journal(dir).with_file_name(zone_store::journal::rewrite::PRUNED)
}

fn records_version(manager: &ConfigManager) -> Option<String> {
    manager
        .zones()
        .zone_view()?
        .records_version(&example_test())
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

/// The time at which the row of `key` settled, where it did.
fn settled_at(manager: &ConfigManager, key: &state::RecordKey) -> Option<i64> {
    match manager
        .control
        .stored_record_change(key, UnixSeconds::new(9_999))
        .unwrap()
        .unwrap()
        .result()
    {
        state::RecordResult::Settled { at, .. } => Some(*at),
        state::RecordResult::Pending { .. } => None,
    }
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

/// A prune whose renamed journal `change` alters at the step of the check of it that `hook`
/// names.
#[cfg(debug_assertions)]
fn renamed_and_changed(
    change: Box<dyn FnOnce(&std::path::Path)>,
    hook: &'static std::thread::LocalKey<
        std::cell::RefCell<Option<zone_store::journal::rewrite::OnFile>>,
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
        Some(crate::command::Pruned::Done { base: 5, .. })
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
        crate::command::tests::replace("notes/a.md", "after\n"),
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
        .zones()
        .submit_update(command("u7", add("g", 7)), 500)
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("is stopped, and takes no update in this process"),
        "{refused}"
    );
}
