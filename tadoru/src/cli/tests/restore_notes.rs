//! The notes of records and the zone clock over a backup and a restore: an archive carries the
//! notes of the files and none of the journal, a restore onto a root with no clock file holds the
//! clock until the resume, a zone that a restore onto a new machine lists keeps a record past its
//! time until the way out of its reason, and the manual says each of these.

#[cfg(debug_assertions)]
use std::sync::Arc;
#[cfg(debug_assertions)]
use std::time::Duration;
#[cfg(debug_assertions)]
use std::time::SystemTime;

#[cfg(debug_assertions)]
use zone_store::zone_clock::{Found, Reading, SharedClock, ZoneClock};

use super::*;
#[cfg(debug_assertions)]
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::restore;
#[cfg(debug_assertions)]
use crate::cli::zone_command::ZoneWitnessCommand;
#[cfg(debug_assertions)]
use crate::cli::zone_command::remake_journal;

/// The records of `home.arpa`: a comment of the file on `www`, and `api` with no note.
#[cfg(debug_assertions)]
const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\nwww IN A 192.0.2.80 ; the web server\n\
                       api IN A 192.0.2.81\n";

/// A start as the binary runs it, which gives its manager and what it published.
#[cfg(debug_assertions)]
fn started(roots: &Roots) -> (ConfigManager, Arc<settings::Live>) {
    config::make_roots(roots).unwrap();
    let _claim = crate::cli::tests::held_as_server(&roots.state.path);
    let now = state::backup::now();
    let live = Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    (manager, live)
}

/// A node with the zone `home` of `home.arpa` with `record_expiry`.
#[cfg(debug_assertions)]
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
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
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

#[cfg(debug_assertions)]
fn www() -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        dns_proto::Name::from_text("www.home.arpa.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 80].into()),
    )
}

/// The seconds since 1970 now.
#[cfg(debug_assertions)]
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A note of `www` with `comment` and the expiry time `expires_at`, through the record route, so
/// the journal holds it, with the server of `roots` running.
#[cfg(debug_assertions)]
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
        (
            String::from("op"),
            config::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        QuotaScope::Shared,
    )
    .unwrap();
    let now = || UnixSeconds::new(i64::try_from(seconds()).unwrap());
    let answered = manager
        .zones()
        .submit_record_change(&sent, &now, &|| true, &now);
    assert!(
        matches!(&answered, config::command::record_submit::RecordChangeOutcome::Answered(
            config::command::record_submit::RecordChangeAnswer::Stored(stored)) if stored.status == 200),
        "{answered:?}"
    );
}

#[cfg(debug_assertions)]
fn archive_of(dir: &tempfile::TempDir, roots: &Roots, name: &str) -> PathBuf {
    let archive = dir.path().join(format!("{name}.tar.gz"));
    backup(roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    archive
}

/// The text of `records.zone` of `home` in the generation that runs on `roots`.
#[cfg(debug_assertions)]
fn records_of(roots: &Roots) -> String {
    let manager = ConfigManager::open(roots).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let files = manager.files_of(running).unwrap();
    let (octets, _) = files
        .get(Path::new("zones/home/records.zone"))
        .unwrap_or_else(|| panic!("revision {running} holds no records.zone of home"));
    String::from_utf8(octets.clone()).unwrap()
}

/// A restore of `archive` onto the fresh node `roots`, and what a new machine needs before its
/// restored zone serves, as `docs/server/backup.md` says: the accept of the serial witness, a start,
/// and the statement that the zone, whose journal the archive does not carry, is not frozen.
#[cfg(debug_assertions)]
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

/// The zone `home` that a start of `roots` serves.
#[cfg(debug_assertions)]
fn served(roots: &Roots) -> zone::Zone {
    let (_manager, live) = started(roots);
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home")
        .unwrap()
        .clone()
}

/// A note in the journal, after the last checkpoint, is in no archive: a restore of an archive of
/// then gives the comment of the file and no expiry time. After a checkpoint, the archive holds the
/// note in `records.zone`, with its `;expires=` mark, and the restored zone gives both. Break: a
/// backup that carries the journal.
#[cfg(debug_assertions)]
#[test]
fn an_archive_holds_the_notes_of_the_files_alone() {
    let (dir, roots) = noted_node();
    let later = seconds() + 30 * 24 * 3600;
    {
        let (manager, _live) = started(&roots);
        note_www(&manager, "k1", "the new web server", later);
    }
    let before = archive_of(&dir, &roots, "before");
    let (_other_dir, other) = adopted();
    restored_onto(&other, &before);
    let zone = served(&other);
    let text = records_of(&other);
    assert!(
        text.contains("the web server") && !text.contains("the new web server"),
        "{text}"
    );
    assert!(!text.contains(";expires="), "{text}");
    assert_eq!(
        zone.comment_of(&www()).map(zone::RecordComment::as_str),
        Some("the web server")
    );
    assert_eq!(zone.expiry_of(&www()), None);

    {
        let (manager, _live) = started(&roots);
        manager
            .zones()
            .checkpoint(
                &zone::ZoneId::new("home").unwrap(),
                (
                    tadoru_core::ChangeOrigin::Filesystem,
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                state::backup::now(),
            )
            .unwrap();
    }
    let after = archive_of(&dir, &roots, "after");
    let (_third_dir, third) = adopted();
    restored_onto(&third, &after);
    let text = records_of(&third);
    assert!(text.contains("the new web server"), "{text}");
    assert!(text.contains(";expires="), "{text}");
    let zone = served(&third);
    assert_eq!(
        zone.comment_of(&www()).map(zone::RecordComment::as_str),
        Some("the new web server")
    );
    assert_eq!(zone.expiry_of(&www()).map(zone::Expiry::get), Some(later));
}

/// A restore keeps the `aging.clock` of the root that it writes and puts none of the archive in its
/// place, so a restore onto a fresh root starts with no file. The restored root's own starts give
/// the reliance from its zones, `record_expiry`, after its first start and after the statement of
/// its freeze state, and its clock is held until the resume, by the rule of failing closed. The
/// resume with the server stopped ends the hold. A restore over the root of the node keeps its
/// file, and the clock runs. Break: a missing file read as a new clock.
#[cfg(debug_assertions)]
#[test]
fn a_restore_onto_a_root_with_no_clock_file_holds_the_clock_until_the_resume() {
    let (dir, roots) = noted_node();
    // The node runs its clock once, which writes its file. Its zone takes a change of its
    // journal, so the restored root needs the statement of its freeze state, as a new machine does.
    let reliance_of = |roots: &Roots| {
        let (_manager, live) = started(roots);
        tasks::zone_clock::reliance(&live.load().zones)
    };
    {
        let (manager, _live) = started(&roots);
        note_www(&manager, "k1", "the web", seconds() + 30 * 24 * 3600);
    }
    let reliance = reliance_of(&roots);
    assert_eq!(reliance, zone_store::zone_clock::Reliance::RecordExpiry);
    let (clock, started_at) = ZoneClock::start(&roots.state.path, Reading::now(), reliance);
    assert_eq!(
        started_at.found,
        Found::Lost,
        "a new node of record_expiry holds too"
    );
    clock.stop(Reading::now()).unwrap();
    zone_store::zone_clock::resume_stopped(
        &roots.state.path,
        Reading::now(),
        tadoru_core::Clock::Synchronized,
    )
    .unwrap();
    let archive = archive_of(&dir, &roots, "node");

    let (_other_dir, other) = adopted();
    restore(&other, &archive, None, true, "0.1.0").unwrap();
    assert!(!other.state.path.join("aging.clock").exists());
    witness::run(
        &other,
        ZoneWitnessCommand::Accept {
            max_expire: Some(604_800),
        },
    )
    .unwrap();
    let first = reliance_of(&other);
    assert_eq!(
        first,
        zone_store::zone_clock::Reliance::RecordExpiry,
        "after the first start"
    );
    witness::settle_freeze(&other, "home", config::Stated::NotFrozen).unwrap();
    let restored = reliance_of(&other);
    assert_eq!(
        restored,
        zone_store::zone_clock::Reliance::RecordExpiry,
        "after the statement"
    );
    let (clock, started_at) = ZoneClock::start(&other.state.path, Reading::now(), restored);
    assert_eq!(started_at.found, Found::Lost);
    assert!(clock.hold().is_some(), "held until the resume");
    clock.stop(Reading::now()).unwrap();
    zone_store::zone_clock::resume_stopped(
        &other.state.path,
        Reading::now(),
        tadoru_core::Clock::Synchronized,
    )
    .unwrap();
    let (clock, started_at) = ZoneClock::start(&other.state.path, Reading::now(), restored);
    assert!(clock.hold().is_none(), "{:?}", started_at.found);
    clock.stop(Reading::now()).unwrap();

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let (clock, started_at) = ZoneClock::start(&roots.state.path, Reading::now(), reliance);
    assert_eq!(
        started_at.found,
        Found::Clean,
        "the restore kept the file of the node"
    );
    assert!(clock.hold().is_none());
    clock.stop(Reading::now()).unwrap();
}

/// A zone restored onto a new machine has no journal, and the revision lists it as unmarked. Its
/// reason says the journal is missing, so its way out is a remake. The checkpoint that the reason
/// of a listed zone with a journal names is refused, and a change of records is `409` `zone-listed`
/// with the remake as its way out. The sweep passes over the zone at its files, and a record past
/// its time stays. The way out of the reason, end to end: `tadoru zone journal remake`, the
/// statement that the zone is not frozen, a start, and the resume of the clock of a stopped server.
/// Then the sweep removes the record. Breaks: the reason of a listed zone given whatever its
/// journal; the detail of the checkpoint for a zone with no journal.
#[cfg(debug_assertions)]
#[test]
fn a_restored_zone_with_no_journal_names_the_remake_and_keeps_a_record_past_its_time() {
    let (dir, roots) = noted_node();
    let due = seconds() + 3600;
    {
        let (manager, _live) = started(&roots);
        note_www(&manager, "k1", "short lived", due);
        manager
            .zones()
            .checkpoint(
                &zone::ZoneId::new("home").unwrap(),
                (
                    tadoru_core::ChangeOrigin::Filesystem,
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                state::backup::now(),
            )
            .unwrap();
    }
    let archive = archive_of(&dir, &roots, "listed");
    let (_other_dir, other) = adopted();
    restored_onto(&other, &archive);
    zone_store::zone_clock::resume_stopped(
        &other.state.path,
        Reading::now(),
        tadoru_core::Clock::Synchronized,
    )
    .unwrap();

    let id = zone::ZoneId::new("home").unwrap();
    let (manager, live) = started(&other);
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(
        states,
        [(
            id.clone(),
            config::ZoneState::AtFiles,
            Arc::from("the journal is missing, and the revision lists the zone as unmarked"),
        )],
        "the reason names the missing journal"
    );
    let checkpoint = manager.zones().checkpoint(
        &id,
        (
            tadoru_core::ChangeOrigin::Filesystem,
            tadoru_core::rights::Authority::Server,
            tadoru_core::Acting::server(),
        ),
        state::backup::now(),
    );
    assert!(
        checkpoint
            .as_ref()
            .is_err_and(|error| error.to_string().contains("it has no journal")),
        "the checkpoint is no way out here: {checkpoint:?}"
    );
    // A change of records is the stored `409` `zone-listed`, whose way out is the remake too.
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
            (
                String::from("op"),
                config::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            QuotaScope::Shared,
        )
        .unwrap();
        let now = || UnixSeconds::new(i64::try_from(seconds()).unwrap());
        manager
            .zones()
            .submit_record_change(&sent, &now, &|| true, &now)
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
        zone_store::zone_clock::Reliance::RecordExpiry,
    );
    let clock = SharedClock::new(clock, sample, |_| tadoru_core::Clock::Synchronized);
    let now = i64::try_from(seconds()).unwrap() + 7200;
    let swept = manager
        .zones()
        .submit_record_expiry(&id, &clock, UnixSeconds::new(now));
    assert!(
        matches!(
            swept,
            config::ExpiryOutcome::Passed(config::PassedOver::AtFiles)
        ),
        "{swept:?}"
    );
    let holds = |live: &settings::Live| {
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
        manager.zones().zone_states(&live.snapshot()),
        [],
        "the zone serves its journal"
    );
    // The time between the file of the clock and the start ahead is the outage of a stopped
    // server, inside which a record waits for the resume.
    clock.resume().unwrap();
    let swept = manager
        .zones()
        .submit_record_expiry(&id, &clock, UnixSeconds::new(now + 1));
    assert!(
        matches!(swept, config::ExpiryOutcome::Removed { removed: 1, .. }),
        "{swept:?}"
    );
    assert!(!holds(&live), "the sweep removed it");
    clock.stop().unwrap().unwrap();
}

/// `docs/server/backup.md` says each point of its sections "Notes, expiry times and the way back"
/// and "Going back to an older build", so a later edit cannot drop one in silence. The notes of the
/// journal after the last checkpoint are not in the archive, and a checkpoint before a backup
/// carries them. A restore keeps the clock file of its root, so a root with none holds the clock
/// until the resume. A zone that a restore lists keeps a record past its expiry time until the way
/// out of its reason. The build before this one refuses the state file, which holds the part
/// `control`, so the way back takes the older binary and a fresh state root, as it does for a build
/// from before the merge. Break: a sentence of one of them dropped.
#[test]
fn the_manual_says_what_an_archive_holds_and_the_way_back() {
    let page = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/server/backup.md"),
    )
    .unwrap();
    let flat = page.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in [
        "## Notes, expiry times and the way back",
        "A note that the journal took after the last checkpoint is not in the archive",
        "before a backup to carry the notes of the journal too",
        "A restore keeps the `aging.clock` of the state root that it writes",
        "the server then holds the zone clock until `tadoru zone clock resume`",
        "A restore over a state root that has the file keeps it",
        "So a record past its expiry time stays until the zone serves its journal again",
        "### Going back to an older build",
        "Do not run an older build on the state root of this build",
        "No check makes such a build refuse the state root of this build",
        "takes the older binary and a fresh state root",
        "so that the older build finds none of the files of this build",
        "A build from before the merge of a zone file also keeps the ledger in a file of its own",
        "a fresh state root, never the one of this build",
        "step 1 is yours to keep",
    ] {
        assert!(flat.contains(said), "docs/server/backup.md lacks: {said}");
    }
}
