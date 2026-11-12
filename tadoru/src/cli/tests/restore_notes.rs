//! The notes of records and the zone clock over a backup and a restore (task 25 of
//! `11-console-parity/01-zone-editing.md`, "The backup boundary", review ZE-P-011): a zone that a
//! restore onto a new machine lists keeps a record past its time until the way out of its reason.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::zone_clock::{Reading, SharedClock, ZoneClock};

use super::*;

/// The records of `home.arpa`: a comment of the file on `www`, and `api` with no note.
const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\nwww IN A 192.0.2.80 ; the web server\n\
                       api IN A 192.0.2.81\n";

/// A start as the binary runs it, which gives its manager and what it published.
fn started(roots: &Roots) -> (ConfigManager, Arc<config::Live>) {
    config::make_roots(roots).unwrap();
    let _claim = Owner::take(&roots.state.path).unwrap();
    let now = state::backup::now();
    let live = Arc::new(config::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    (manager, live)
}

/// A node with the zone `home` of `home.arpa` with `record_expiry`.
fn noted_node() -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted();
    let records = zone_file(&dir, "home.zone", RECORDS);
    import_zone(&roots, "home", Some("home.arpa"), &records).unwrap();
    let _claim = claim(&roots, CONFIG_WAY_OUT).unwrap();
    open(&roots)
        .unwrap()
        .submit(
            config::Command {
                id: config::CommandId::new("expiry-on").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::Set {
                    path: PathBuf::from("zones/home/zone.toml"),
                    setting: "record_expiry".into(),
                    value: "true".into(),
                },
            },
            state::backup::now(),
        )
        .unwrap();
    (dir, roots)
}

fn www() -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        dns_proto::Name::from_text("www.home.arpa.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 80].into()),
    )
}

/// The seconds since 1970 now.
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A note of `www` with `comment` and the expiry time `expires_at`, through the record route, so
/// the journal holds it, with the server of `roots` running.
fn note_www(manager: &ConfigManager, key: &str, comment: &str, expires_at: u64) {
    use config::command::record_change::{CallerId, IdempotencyKey, QuotaScope, RecordSubmission};
    let lists = zone::Lists {
        notes: vec![zone::Note {
            item: zone::Item::new(www().name, www().rdata),
            comment: zone::NoteField::Set(comment.to_owned()),
            expires_at: zone::NoteField::Set(expires_at),
        }],
        ..zone::Lists::default()
    };
    let sent = RecordSubmission::new(
        zone::ZoneId::new("home").unwrap(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new(key).unwrap(),
        lists,
        None,
        String::from("op"),
        QuotaScope::Shared,
    )
    .unwrap();
    let now = || i64::try_from(seconds()).unwrap();
    let answered = manager.submit_record_change(&sent, &now, &|| true, &now);
    assert!(
        matches!(&answered, config::command::record_submit::RecordChangeOutcome::Answered(
            config::command::record_submit::RecordChangeAnswer::Stored(stored)) if stored.status == 200),
        "{answered:?}"
    );
}

fn archive_of(dir: &tempfile::TempDir, roots: &Roots, name: &str) -> PathBuf {
    let archive = dir.path().join(format!("{name}.tar.gz"));
    backup(roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    archive
}

/// A restore of `archive` onto the fresh node `roots`, and what a new machine needs before its
/// restored zone serves, as `manual/backup.md` says: the accept of the serial witness, a start,
/// and the statement that the zone, whose journal the archive does not carry, is not frozen.
fn restored_onto(roots: &Roots, archive: &Path) {
    restore(roots, archive, None, true, "0.1.0").unwrap();
    witness::run(
        roots,
        ZoneWitnessCommand::Accept {
            max_expire: Some(604_800),
        },
    )
    .unwrap();
    drop(started(roots));
    witness::settle_freeze(roots, "home", config::Stated::NotFrozen).unwrap();
}

/// A zone restored onto a new machine has no journal, and the revision lists it as unmarked. Its
/// reason says the journal is missing, so its way out is a remake. The checkpoint that the reason
/// of a listed zone with a journal names is refused, and a change of records is `409`
/// `zone-listed` with the remake as its way out. The sweep passes over the zone at its files, and a
/// record past its time stays. The way out of the reason, end to end: `tadoru zone journal remake`,
/// the statement that the zone is not frozen, a start, and the resume of the clock of a stopped
/// server. Then the sweep removes the record ("The backup boundary", decision 538). Breaks: the
/// reason of a listed zone given whatever its journal; the detail of the checkpoint for a zone with
/// no journal.
#[cfg(debug_assertions)]
#[test]
fn a_restored_zone_with_no_journal_names_the_remake_and_keeps_a_record_past_its_time() {
    let (dir, roots) = noted_node();
    let due = seconds() + 3600;
    {
        let (manager, _live) = started(&roots);
        note_www(&manager, "k1", "short lived", due);
        manager
            .checkpoint(
                &zone::ZoneId::new("home").unwrap(),
                tadoru_core::ChangeOrigin::Filesystem,
                state::backup::now(),
            )
            .unwrap();
    }
    let archive = archive_of(&dir, &roots, "listed");
    let (_other_dir, other) = adopted();
    restored_onto(&other, &archive);
    config::zone_clock::resume_stopped(
        &other.state.path,
        Reading::now(),
        tadoru_core::Clock::Synchronized,
    )
    .unwrap();

    let id = zone::ZoneId::new("home").unwrap();
    let (manager, live) = started(&other);
    let states = manager.zone_states(&live.snapshot());
    assert_eq!(
        states,
        [(
            id.clone(),
            config::ZoneState::AtFiles,
            Arc::from("the journal is missing, and the revision lists the zone as unmarked"),
        )],
        "the reason names the missing journal"
    );
    let checkpoint = manager.checkpoint(
        &id,
        tadoru_core::ChangeOrigin::Filesystem,
        state::backup::now(),
    );
    assert!(
        checkpoint
            .as_ref()
            .is_err_and(|error| error.to_string().contains("it has no journal")),
        "the checkpoint is no way out here: {checkpoint:?}"
    );
    // A change of records is the stored `409` `zone-listed`, whose way out is the remake too
    // (review MJ-A-001).
    let listed = {
        use config::command::record_change::{
            CallerId, IdempotencyKey, QuotaScope, RecordSubmission,
        };
        let lists = zone::Lists {
            notes: vec![zone::Note {
                item: zone::Item::new(www().name, www().rdata),
                comment: zone::NoteField::Set(String::from("a note")),
                expires_at: zone::NoteField::Keep,
            }],
            ..zone::Lists::default()
        };
        let sent = RecordSubmission::new(
            id.clone(),
            CallerId::new("acct-1").unwrap(),
            &IdempotencyKey::new("k-listed").unwrap(),
            lists,
            None,
            String::from("op"),
            QuotaScope::Shared,
        )
        .unwrap();
        let now = || i64::try_from(seconds()).unwrap();
        manager.submit_record_change(&sent, &now, &|| true, &now)
    };
    let config::command::record_submit::RecordChangeOutcome::Answered(
        config::command::record_submit::RecordChangeAnswer::Stored(stored),
    ) = listed
    else {
        panic!("{listed:?}")
    };
    let body: serde_json::Value = serde_json::from_slice(&stored.body).unwrap();
    assert_eq!(
        (stored.status, &body["rule"]),
        (409, &serde_json::json!("zone-listed"))
    );
    assert_eq!(
        body["detail"],
        "zone home has no journal, and nothing says which updates its files hold. Stop the \
         server, run tadoru zone journal remake home, then tadoru zone journal settle-freeze \
         home --not-frozen, and start the server"
    );

    // A clock two hours ahead of the wall, so the record is past its time.
    let ahead = SystemTime::now() + Duration::from_secs(2 * 3600);
    let sample = move || Reading::new(ahead, Duration::from_secs(10)).into();
    let (clock, _) = ZoneClock::start(
        &other.state.path,
        sample(),
        config::zone_clock::Reliance::RecordExpiry,
    );
    let clock = SharedClock::new(clock, sample, |_| tadoru_core::Clock::Synchronized);
    let now = i64::try_from(seconds()).unwrap() + 7200;
    let swept = manager.submit_record_expiry(&id, &clock, now);
    assert!(
        matches!(
            swept,
            config::ExpiryOutcome::Passed(config::PassedOver::AtFiles)
        ),
        "{swept:?}"
    );
    let holds = |live: &config::Live| {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &id)
            .unwrap()
            .holds()
            .any(|record| record.name == www().name)
    };
    assert!(holds(&live), "the record stays");
    drop(manager);

    remake_journal(&other, "home").unwrap();
    witness::settle_freeze(&other, "home", config::Stated::NotFrozen).unwrap();
    let (manager, live) = started(&other);
    assert_eq!(
        manager.zone_states(&live.snapshot()),
        [],
        "the zone serves its journal"
    );
    // The time between the file of the clock and the start ahead is the outage of a stopped
    // server, inside which a record waits for the resume (task 17).
    clock.resume().unwrap();
    let swept = manager.submit_record_expiry(&id, &clock, now + 1);
    assert!(
        matches!(swept, config::ExpiryOutcome::Removed { removed: 1, .. }),
        "{swept:?}"
    );
    assert!(!holds(&live), "the sweep removed it");
    clock.stop().unwrap().unwrap();
}
