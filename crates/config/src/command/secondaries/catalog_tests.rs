//! A catalog zone through the manager: a revision takes the kind, its snapshot keeps the members
//! that took a salt, and each build takes its serial from the row of its apex in the serial
//! witness.

#[cfg(debug_assertions)]
use std::sync::Arc;
use tadoru_core::Revision;

#[cfg(debug_assertions)]
#[cfg(debug_assertions)]
use crate::command::tests::roots_of;
use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};
#[cfg(debug_assertions)]
use dns_proto::{Name, Serial};
#[cfg(debug_assertions)]
use settings::live::Live;
#[cfg(debug_assertions)]
use state::{WitnessRow, WitnessState};
use tadoru_core::ChangeOrigin;

const NOW: i64 = 1_791_374_400;
const CATALOG: &str = "name = \"catalog.invalid\"\nkind = \"catalog\"\n";

/// The `zone.toml` of the catalog zone `catalog`.
fn meta() -> std::path::PathBuf {
    std::path::PathBuf::from("zones/catalog/zone.toml")
}

/// Submit the command `name` that writes `content` as the `zone.toml` of the catalog zone.
fn write(
    manager: &ConfigManager,
    name: &str,
    content: &str,
    now: i64,
) -> Result<Revision, CommandError> {
    let payload = match manager.files_of(manager.generations.current()?.unwrap_or(Revision::new(0)))
    {
        Ok(files) if files.contains_key(&meta()) => Payload::ReplaceFile {
            path: meta(),
            content: content.into(),
        },
        _ => Payload::CreateFile {
            path: meta(),
            content: content.into(),
        },
    };
    let command = Command {
        id: id(name),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    manager
        .submit(command, tadoru_core::UnixSeconds::new(now))
        .map(|done| done.revision)
}

/// Submit the command `name` with `payload`.
fn submit(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) -> Result<Revision, CommandError> {
    let command = Command {
        id: id(name),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    manager
        .submit(command, tadoru_core::UnixSeconds::new(now))
        .map(|done| done.revision)
}

/// The catalog zone of `zones`, with its serial.
fn serial_in(zones: &zone::Zones) -> Option<u32> {
    zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .and_then(|zone| zone.held_soa().map(|soa| soa.serial.value()))
}

/// A manager takes a revision with a catalog zone, with no switch to turn on, and its snapshot
/// names the zone among its catalog zones. Break: the refusal of the kind kept in the judge of a
/// revision.
#[test]
fn a_manager_takes_a_catalog() {
    let (_dir, manager) = manager();
    let revision = write(&manager, "add-catalog", CATALOG, NOW).expect("the kind is on");
    let snapshot = manager.snapshot_of(revision).unwrap();
    assert!(serial_in(&snapshot.zones.clone().check().unwrap()).is_some());
    assert!(
        snapshot
            .catalogs
            .contains(&zone::ZoneId::new("catalog").unwrap())
    );
}

/// The snapshot of a revision keeps each member that the build of its catalog zone gave a salt:
/// `m161296.example` meets `m1335177.example`, whose name comes first. At the epoch 1 the two do
/// not meet, and the snapshot keeps none. Break: `Unserved::serve` drops the salted members, or
/// the judge takes them out before it serves.
#[test]
fn the_snapshot_keeps_the_salted_members() {
    let (_dir, manager) = manager();
    let member = |id: &str, epoch: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
        content: format!("name = \"{id}.example\"\ncatalog = \"catalog\"\n{epoch}"),
    };
    let records = |id: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/records.zone")),
        content: String::from(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.invalid.\n",
        ),
    };
    let batch = |epoch: &str| {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: meta(),
                content: String::from(CATALOG),
            },
            member("m1335177", epoch),
            records("m1335177"),
            member("m161296", epoch),
            records("m161296"),
        ])
    };
    let salted_of = |revision| {
        let snapshot = manager.snapshot_of(revision).unwrap();
        snapshot
            .salted
            .iter()
            .map(|salted| {
                (
                    salted.catalog().as_str().to_owned(),
                    salted.member().zone().to_string(),
                    salted.member().salt(),
                    salted.member().meets().to_string(),
                )
            })
            .collect::<Vec<_>>()
    };
    let revision = submit(&manager, "add-two", batch(""), NOW).unwrap();
    assert_eq!(
        salted_of(revision),
        [(
            String::from("catalog"),
            String::from("m161296.example."),
            1,
            String::from("m1335177.example.")
        )]
    );
    let control = submit(
        &manager,
        "epoch-one",
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/m1335177/zone.toml"),
                content: String::from(
                    "name = \"m1335177.example\"\ncatalog = \"catalog\"\ncatalog_epoch = 1\n",
                ),
            },
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/m161296/zone.toml"),
                content: String::from(
                    "name = \"m161296.example\"\ncatalog = \"catalog\"\ncatalog_epoch = 1\n",
                ),
            },
        ]),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(salted_of(control), []);
}

#[cfg(debug_assertions)]
/// The row of the serial witness of `catalog.invalid` at `serial`, with the digest of its build at
/// that serial with the timers of the built-in `[zones]`.
fn row_at(serial: u32) -> WitnessRow {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let build = zone::catalog::build(
        zone::ZoneId::new("catalog").unwrap(),
        apex.clone(),
        &[],
        Serial::new(serial),
        zone::catalog::Timers::new(3600, 900),
    )
    .unwrap();
    WitnessRow {
        apex: apex.wire().to_ascii_lowercase(),
        first: Serial::new(serial),
        serial: Serial::new(serial),
        digest: Some(build.digest().octets()),
        digest_version: zone::ContentDigest::VERSION,
        state: WitnessState::Served,
        zone_id: Some(String::from("catalog")),
        served_at: tadoru_core::UnixSeconds::new(NOW),
        max_expire: None,
        spent_at: None,
    }
}

/// Where the apex of a catalog zone has a row in the serial witness, every build of the manager
/// takes the serial of the row, and never the seconds since 1970: the snapshot of a start, its
/// publish, and the judge of a later revision that changes `query_from`, which serves at the same
/// serial. Break: the manager passes no rows to `validate`, so each build takes the seconds, and
/// the serials below differ from 9. The row is written as it is, which a build with debug
/// assertions alone can do.
#[cfg(debug_assertions)]
#[test]
fn a_catalog_takes_the_serial_of_the_row_of_its_apex() {
    let (dir, manager) = manager();
    let revision = write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    // The control: with no witness, the build takes the seconds since 1970.
    let offline = manager.snapshot_of(revision).unwrap();
    let seconds = serial_in(&offline.zones.clone().check().unwrap()).unwrap();
    assert!(seconds > 1_700_000_000, "{seconds}");
    drop(manager);
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    store.write_row_as_is(&row_at(9)).unwrap();
    drop(store);

    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(tadoru_core::UnixSeconds::new(NOW + 10))
        .unwrap();
    manager
        .recover(tadoru_core::UnixSeconds::new(NOW + 10))
        .unwrap();
    let apex = Name::from_text("catalog.invalid").unwrap();
    assert_eq!(
        manager.witness().witness_serials(&apex),
        Some((Serial::new(9), Serial::new(9)))
    );
    let snapshot = manager.snapshot_of(revision).unwrap();
    assert_eq!(serial_in(&snapshot.zones.clone().check().unwrap()), Some(9));
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    assert_eq!(
        serial_in(&live.load().zones),
        Some(9),
        "the start serves at the row"
    );
    let text = format!("{CATALOG}query_from = [\"127.0.0.0/8\", \"::1/128\", \"192.0.2.53/32\"]\n");
    write(&manager, "edit-catalog", &text, NOW + 20).unwrap();
    let published = live.load();
    let zone = published
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .unwrap();
    assert_eq!(zone.stopped(), None);
    assert_eq!(zone.held_soa().map(|soa| soa.serial.value()), Some(9));
    assert_eq!(
        zone.overrides().query_from().map(<[_]>::len),
        Some(3),
        "the revision is the one that serves"
    );
}

/// Put a file in the place of the journal of zone `id` in the state root of `dir`: a trace of a
/// journal under that id, whatever it holds.
fn trace_under(dir: &tempfile::TempDir, id: &str) {
    let place = dir.path().join("state").join(crate::ZONES_DIR).join(id);
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(
        place.join(zone_store::journal::FILE),
        b"a journal of a primary",
    )
    .unwrap();
}

/// The words and the setting of a refusal of the configuration.
fn refused(answer: Result<Revision, CommandError>) -> (Option<String>, String) {
    match answer {
        Err(CommandError::Invalid(error)) => (error.setting.clone(), error.to_string()),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// A catalog zone at an id that holds a trace of a journal of a primary is refused, naming
/// `kind`, as the server replays no journal onto it. The control: a catalog at an id with no trace
/// is taken. Break: the look for a trace taken out of `refuse_catalogs`.
#[test]
fn a_catalog_at_an_id_with_a_journal_is_refused() {
    let (dir, manager) = manager();
    trace_under(&dir, "catalog");
    let before = manager.generations.current().unwrap();
    let (setting, said) = refused(write(&manager, "over-a-journal", CATALOG, NOW));
    assert_eq!(setting.as_deref(), Some("kind"));
    assert!(
        said.contains("holds the journal of a primary zone"),
        "{said}"
    );
    assert_eq!(manager.generations.current().unwrap(), before);
    std::fs::remove_dir_all(
        dir.path()
            .join("state")
            .join(crate::ZONES_DIR)
            .join("catalog"),
    )
    .unwrap();
    write(&manager, "no-journal", CATALOG, NOW + 10).expect("no trace under the id");
}

/// A hand edit that keeps a running catalog zone at an id where a trace of a journal of a primary
/// stands is refused, the edit back to a primary among them, and its deletion passes. Break: skip
/// every running catalog in the check of a hand edit, whatever trace stands under its id.
#[test]
fn a_hand_edit_of_a_catalog_over_a_journal_is_refused() {
    let (dir, manager) = manager();
    write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    trace_under(&dir, "catalog");
    let to_primary = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: meta(),
            content: String::from("name = \"catalog.invalid\"\nkind = \"primary\"\n"),
        },
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/catalog/records.zone"),
            content: String::from(crate::command::tests::ZONE_RECORDS)
                .replace("example.test", "catalog.invalid"),
        },
    ]);
    let submit = |name: &str, payload: Payload, now: i64| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager
            .submit(command, tadoru_core::UnixSeconds::new(now))
            .map(|done| done.revision)
    };
    let (_, said) = refused(submit("to-primary", to_primary, NOW + 10));
    assert!(
        said.contains("holds the journal of a primary zone"),
        "{said}"
    );
    let deleted = Payload::DeleteFile { path: meta() };
    submit("deleted", deleted, NOW + 20).expect("the deletion of the catalog passes");
}

/// A start whose running revision holds a catalog zone at an id where a journal file stands stops
/// the catalog with the words of its kind, and replays nothing onto it. Break: the catalog taken
/// out of the replay of the start, which then reads the file as the journal of the zone.
#[test]
fn a_start_stops_a_catalog_over_a_journal() {
    let (dir, manager) = manager();
    let revision = write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    drop(manager);
    trace_under(&dir, "catalog");
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(std::sync::Arc::clone(&live));
    manager
        .recover(tadoru_core::UnixSeconds::new(NOW + 10))
        .unwrap();
    let snapshot = manager.snapshot_of(revision).unwrap();
    let replayed = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    let published = live.load();
    let zone = published
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .expect("the catalog is in the set");
    let reason = zone.stopped().expect("the catalog is stopped");
    assert!(reason.contains("this catalog zone is at an id"), "{reason}");
    drop(replayed);
}

/// A catalog zone that the start stops over a journal keeps its name alone, and the snapshot still
/// lists its members, as its build listed them, for the readers of the API. Break: the members
/// read from the zone that the start stopped, which then lists none.
#[test]
fn a_stopped_catalog_keeps_its_members_in_the_snapshot() {
    let (dir, manager) = manager();
    let revision = submit(
        &manager,
        "add-catalog",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: meta(),
                content: String::from(CATALOG),
            },
            Payload::CreateFile {
                path: std::path::PathBuf::from("zones/member/zone.toml"),
                content: String::from("name = \"member.example\"\ncatalog = \"catalog\"\n"),
            },
            Payload::CreateFile {
                path: std::path::PathBuf::from("zones/member/records.zone"),
                content: String::from(
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.invalid.\n",
                ),
            },
        ]),
        NOW,
    )
    .unwrap();
    drop(manager);
    trace_under(&dir, "catalog");
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(std::sync::Arc::clone(&live));
    manager
        .recover(tadoru_core::UnixSeconds::new(NOW + 10))
        .unwrap();
    let snapshot = manager.snapshot_of(revision).unwrap();
    let replayed = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    let published = live.load();
    let catalog = zone::ZoneId::new("catalog").unwrap();
    let stopped = published
        .zones
        .iter()
        .find(|zone| zone.id() == &catalog)
        .expect("the catalog is in the set");
    assert!(stopped.stopped().is_some(), "the start stops the catalog");
    assert!(
        zone::catalog::Catalog::read(stopped).is_err(),
        "a stopped zone holds no list"
    );
    let members: Vec<String> = published
        .catalog_members
        .get(&catalog)
        .expect("the snapshot keeps the members of the catalog")
        .members()
        .iter()
        .map(|member| member.zone().to_string())
        .collect();
    assert_eq!(members, ["member.example."]);
    drop(replayed);
}

/// The revision that a restore puts back builds each catalog zone at the serial of its row in the
/// witness after the restore, which the restore passes to `snapshot_in`, as the start after it
/// does. The control: with no rows, the seconds since 1970. Break: `snapshot_in` passes no rows to
/// `validate`.
#[test]
fn a_restored_revision_takes_the_rows_of_the_restore() {
    let (dir, manager) = manager();
    let revision = write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    let roots = crate::command::tests::roots_of(&dir);
    let directory = manager.generations.directory(revision);
    drop(manager);
    let row = crate::testing::row_at(9, crate::testing::BUILT_IN);
    let rows = |apex: &dns_proto::Name<'_>| row(apex);
    let restored = crate::command::snapshot_in(&directory, &roots, revision, &rows).unwrap();
    assert_eq!(serial_in(&restored.zones.check().unwrap()), Some(9));
    let none = crate::command::snapshot_in(&directory, &roots, revision, &settings::zones::no_row)
        .unwrap();
    let seconds = serial_in(&none.zones.check().unwrap()).unwrap();
    assert!(seconds > 1_700_000_000, "{seconds}");
}

/// A trace under a catalog zone that the revision that runs holds already refuses no later
/// revision: an edit of another zone passes, and the catalog is left to the stop of the start. A
/// new catalog at an id with a trace is still refused. Break: look for a trace under every catalog
/// of the revision, which then refuses the edit of the other zone.
#[test]
fn a_trace_under_a_running_catalog_refuses_no_other_edit() {
    let (dir, manager) = manager();
    write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    trace_under(&dir, "catalog");
    let other = |id: &str, name: &str| Command {
        id: crate::command::tests::id(name),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
            content: format!("name = \"{id}.invalid\"\nkind = \"catalog\"\n"),
        },
    };
    manager
        .submit(
            other("second", "add-second"),
            tadoru_core::UnixSeconds::new(NOW + 10),
        )
        .expect("an edit of another zone passes");
    trace_under(&dir, "third");
    let answer = manager
        .submit(
            other("third", "add-third"),
            tadoru_core::UnixSeconds::new(NOW + 20),
        )
        .map(|done| done.revision);
    let (setting, said) = refused(answer);
    assert_eq!(setting.as_deref(), Some("kind"));
    assert!(said.contains("zones/third/zone.toml"), "{said}");
}

/// The words of a catalog over a trace follow the trace: another id for a journal found under its
/// id, no other id for history that every id meets, and a look again for a look that failed.
/// Break: one way out for every trace.
#[test]
fn the_words_of_a_catalog_over_a_trace_follow_the_trace() {
    use crate::command::stub_trace::Trace;
    let id = zone::ZoneId::new("catalog").unwrap();
    let found = super::catalog_with_journal(&id, &Trace::Found(String::from("a file")));
    assert!(
        found.contains("under another id") && found.contains("(found: a file)"),
        "{found}"
    );
    let untied = super::catalog_with_journal(&id, &Trace::Untied(String::from("history")));
    assert!(
        untied.contains("every id meets it") && !untied.contains("under another id"),
        "{untied}"
    );
    let failed = super::catalog_with_journal(&id, &Trace::Failed(String::from("no ledger")));
    assert!(
        failed.contains("Try again once the ledger") && !failed.contains("under another id"),
        "{failed}"
    );
}

/// A place under a running catalog zone that does not read as a journal, a directory at
/// `updates.jnl`, refuses no later revision: the reading of a generation stops the catalog by its
/// name, as the start does, and reads nothing of that place. Break: read the place as the journal
/// of the catalog, which refuses the edit of the other zone.
#[test]
fn a_generation_stops_a_catalog_over_a_place_that_does_not_read() {
    let (dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    write(&manager, "add-catalog", CATALOG, NOW).unwrap();
    let place = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("catalog")
        .join(zone_store::journal::FILE);
    std::fs::create_dir_all(&place).unwrap();
    let other = Command {
        id: crate::command::tests::id("add-other"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path: std::path::PathBuf::from("zones/other/zone.toml"),
            content: String::from("name = \"other.invalid\"\nkind = \"catalog\"\n"),
        },
    };
    manager
        .submit(other, tadoru_core::UnixSeconds::new(NOW + 10))
        .expect("an edit of another zone passes");
    let published = live.load();
    let catalog = published
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .expect("the catalog is in the set");
    let reason = catalog
        .stopped()
        .expect("the catalog is stopped by its name");
    assert!(reason.contains("this catalog zone is at an id"), "{reason}");
}
