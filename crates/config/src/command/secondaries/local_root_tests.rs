//! A local root through the manager: each way a revision takes one, and the one local root of a
//! revision.

use tadoru_core::ChangeOrigin;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};

const NOW: i64 = 1_791_374_400;
const LOCAL_ROOT: &str = "name = \".\"\nkind = \"local_root\"\n";

/// Submit the command `name` that writes `content` as the `zone.toml` of zone `zone`.
fn write(
    manager: &ConfigManager,
    name: &str,
    zone: &str,
    content: &str,
) -> Result<Revision, CommandError> {
    let path = std::path::PathBuf::from(format!("zones/{zone}/zone.toml"));
    let command = Command {
        id: id(name),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path,
            content: content.into(),
        },
    };
    manager
        .submit(command, UnixSeconds::new(NOW))
        .map(|done| done.revision)
}

/// The refusal of the configuration in `answer`.
fn refusal(answer: Result<Revision, CommandError>) -> settings::error::ConfigError {
    match answer {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// The id of the local root of the revision `revision` of `manager`, where it holds one, and
/// whether the zones that answer clients hold none at its id or at the root.
fn root_of(manager: &ConfigManager, revision: u64) -> (Option<String>, bool) {
    let snapshot = manager.snapshot_of(Revision::new(revision)).unwrap();
    let held = snapshot
        .local_root
        .as_ref()
        .map(|root| root.id().as_str().to_owned());
    let zones = snapshot.zones.clone().check().unwrap();
    let apart = zones
        .iter()
        .all(|zone| zone.id().as_str() != "root" && !zone.apex().is_root());
    (held, apart)
}

/// A manager with no hook takes a revision with a local root by a command: the revision
/// holds it as its local root, and the zones that answer clients hold no zone at its id or at the
/// root. Break: the judge refuses every revision that holds a local root.
#[test]
fn a_manager_takes_a_local_root_by_a_command() {
    let (_dir, manager) = manager();
    let revision = write(&manager, "add-root", "root", LOCAL_ROOT).expect("the kind is on");
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
    assert_eq!(
        root_of(&manager, revision.value()),
        (Some(String::from("root")), true)
    );
}

/// The first start adopts a config root that holds a local root, as a start of the
/// binary does. Break: the judge refuses a local root in an adoption alone.
#[test]
fn the_first_start_adopts_a_local_root() {
    let (dir, manager) = manager();
    let place = dir.path().join("config").join("zones").join("root");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join("zone.toml"), LOCAL_ROOT).unwrap();
    let revision = manager
        .adopt(UnixSeconds::new(NOW))
        .unwrap()
        .expect("a first revision");
    assert_eq!(
        root_of(&manager, revision.value()),
        (Some(String::from("root")), true)
    );
}

/// The watcher sends a `zone.toml` of a local root that an editor wrote into the config root of a
/// running server as a command, which lands. The binary runs the watcher itself in
/// `tadoru/tests/local_root_run.rs`. Break: the judge refuses every revision with a local root.
#[test]
fn the_watcher_takes_a_local_root_by_a_hand_edit() {
    let (dir, manager) = manager();
    let first = manager
        .adopt(UnixSeconds::new(NOW))
        .unwrap()
        .expect("a first revision");
    let manager = std::sync::Arc::new(manager);
    let place = dir.path().join("config").join("zones").join("root");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join("zone.toml"), LOCAL_ROOT).unwrap();
    let reconciler = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager));
    let done = reconciler.reconcile(UnixSeconds::new(NOW + 10)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    let edited = manager.generations.current().unwrap().unwrap();
    assert_ne!(edited, first, "{done:?}");
    assert_eq!(
        root_of(&manager, edited.value()),
        (Some(String::from("root")), true)
    );
}

/// The pass of a start takes a `zone.toml` of a local root that an editor wrote while the server
/// was stopped. The binary runs that pass itself in `tadoru/tests/local_root_run.rs`. Break: the
/// judge refuses every revision with a local root.
#[test]
fn the_pass_of_a_start_takes_a_local_root_written_while_stopped() {
    let (dir, manager) = manager();
    let first = manager
        .adopt(UnixSeconds::new(NOW))
        .unwrap()
        .expect("a first revision");
    drop(manager);
    let place = dir.path().join("config").join("zones").join("root");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join("zone.toml"), LOCAL_ROOT).unwrap();
    let stopped =
        std::sync::Arc::new(ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap());
    let done = crate::watcher::Reconciler::new(std::sync::Arc::clone(&stopped))
        .reconcile_at_start(UnixSeconds::new(NOW + 10))
        .unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    let started = stopped.generations.current().unwrap().unwrap();
    assert_ne!(started, first, "{done:?}");
    assert_eq!(
        root_of(&stopped, started.value()),
        (Some(String::from("root")), true)
    );
}

/// A rollback to a revision that holds a local root lands, and the revision in force
/// holds the local root again. Break: the judge refuses a local root in a rollback alone.
#[test]
fn a_rollback_to_a_revision_with_a_local_root_lands() {
    let (_dir, manager) = manager();
    let with_root = write(&manager, "add-root", "root", LOCAL_ROOT).expect("one local root");
    let delete = Command {
        id: id("delete-root"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/root/zone.toml"),
        },
    };
    let without = manager
        .submit(delete, UnixSeconds::new(NOW + 10))
        .unwrap()
        .revision;
    assert_eq!(root_of(&manager, without.value()).0, None);
    let back = Command {
        id: id("back"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Rollback { to: with_root },
    };
    let rolled = manager
        .submit(back, UnixSeconds::new(NOW + 20))
        .expect("the rollback")
        .revision;
    assert_eq!(manager.generations.current().unwrap(), Some(rolled));
    assert_eq!(
        root_of(&manager, rolled.value()),
        (Some(String::from("root")), true)
    );
}

/// A revision that adds a second local root under another id is refused,
/// naming both ids, and the running revision stays. Break: the rule of one local root dropped
/// from the set.
#[test]
fn a_manager_refuses_a_second_local_root() {
    let (_dir, manager) = manager();
    let first = write(&manager, "add-root", "root", LOCAL_ROOT).expect("one local root");
    let refused = refusal(write(&manager, "add-second", "the-root", LOCAL_ROOT));
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused.to_string().contains("zones/the-root/zone.toml")
            && refused
                .to_string()
                .contains("is \"local_root\" in zone the-root, and zone root is a local root too"),
        "{refused}"
    );
    assert_eq!(manager.generations.current().unwrap(), Some(first));
}

/// A change of the settings of a running local root lands through the check of a hand edit, with
/// a trace of a journal of a primary under its id and with none: no journal is ever replayed onto
/// a local root. The control: a catalog zone over a trace is still refused, in
/// `catalog_tests.rs`. Break: the local root left to the read of a zone with records, which
/// refuses it as a zone that does not read.
#[test]
fn a_change_of_the_settings_of_a_local_root_lands() {
    let (dir, manager) = manager();
    write(&manager, "add-root", "root", LOCAL_ROOT).expect("one local root");
    let set = |name: &str, value: bool, at: i64| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Set {
                path: std::path::PathBuf::from("zones/root/zone.toml"),
                setting: String::from("enabled"),
                value: value.to_string(),
            },
        };
        manager
            .submit(command, UnixSeconds::new(at))
            .map(|done| done.revision)
    };
    set("off", false, NOW + 10).expect("a change with no trace");
    let place = dir.path().join("state").join(crate::ZONES_DIR).join("root");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(
        place.join(zone_store::journal::FILE),
        b"a journal of a primary",
    )
    .unwrap();
    set("on", true, NOW + 20).expect("a change over a trace");
}

/// The local root over a real journal of a primary zone with a transaction: an edit that turns it
/// into a primary with a `records.zone` is refused, naming the journal, because the new zone would
/// replay it. The controls: an edit that keeps it a local root lands, and so does its delete.
/// Break: the exemption for every edit of a running local root, whatever kind it becomes.
#[test]
fn a_local_root_over_a_journal_takes_no_change_of_kind() {
    use crate::command::journal::updates::tests::{add, command as update, serving_with};
    let (_dir, manager, _live) = serving_with(|manager| manager);
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(110))
        .expect("an update journals a transaction");
    let meta = std::path::PathBuf::from("zones/example-test/zone.toml");
    let submit = |name: &str, payload: Payload, at: i64| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager
            .submit(command, UnixSeconds::new(at))
            .map(|done| done.revision)
    };
    submit(
        "delete-primary",
        Payload::Batch(vec![
            Payload::DeleteFile { path: meta.clone() },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        120,
    )
    .expect("the primary goes, and its journal stays");
    submit(
        "local-root",
        Payload::CreateFile {
            path: meta.clone(),
            content: LOCAL_ROOT.into(),
        },
        130,
    )
    .expect("a local root over a trace is made");
    let to_primary = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: meta.clone(),
            content: String::from("name = \"example.test\"\nkind = \"primary\"\n"),
        },
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: String::from(
                "$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n",
            ),
        },
    ]);
    let refused = refusal(submit("to-primary", to_primary, 140));
    assert!(
        refused
            .to_string()
            .contains("is the local root, and its id holds the journal of a primary zone"),
        "{refused}"
    );
    submit(
        "off",
        Payload::Set {
            path: meta.clone(),
            setting: String::from("enabled"),
            value: String::from("false"),
        },
        150,
    )
    .expect("a change that keeps the local root");
    submit(
        "delete-root",
        Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        },
        160,
    )
    .expect("its delete");
}

/// A checkpoint that reaches the applier where the revision that runs holds the zone as the local
/// root, as a revision that lands after the check of a route makes it, is refused under the lock,
/// naming `kind`, before any work on a journal: the journal of the primary that was there and a
/// `.new` left beside it stay as they were. A key that a checkpoint of the primary settled before
/// the change of kind, with its refusal of a zone with no journal, still answers that refusal as
/// its first try. Break: the refusal of the local root dropped from the checkpoint, so the finish
/// of the journal moves the `.new` aside.
#[test]
fn a_checkpoint_of_a_local_root_is_refused_before_the_journal() {
    use crate::command::journal::updates::tests::{add, command as update, serving_with};
    let (dir, manager, _live) = serving_with(|manager| manager);
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = ChangeOrigin::Api {
        user: String::from("ops"),
    };
    let keyed = |at: i64| {
        let answer = manager
            .zones()
            .checkpoint_keyed(
                &zone,
                id("cp-key"),
                (
                    origin.clone(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(at),
            )
            .map(|done| done.checkpointed);
        format!("{answer:?}")
    };
    let first = keyed(105);
    assert!(first.contains("it has no journal"), "{first}");
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(110))
        .expect("an update journals a transaction");
    let meta = std::path::PathBuf::from("zones/example-test/zone.toml");
    let submit = |name: &str, payload: Payload, at: i64| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager
            .submit(command, UnixSeconds::new(at))
            .map(|done| done.revision)
    };
    submit(
        "delete-primary",
        Payload::Batch(vec![
            Payload::DeleteFile { path: meta.clone() },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        120,
    )
    .expect("the primary goes, and its journal stays");
    submit(
        "local-root",
        Payload::CreateFile {
            path: meta,
            content: LOCAL_ROOT.into(),
        },
        130,
    )
    .expect("a local root over a trace is made");
    let place = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("example-test");
    let new = place.join("updates.jnl.new");
    std::fs::write(&new, b"a journal that a writer left").unwrap();
    let journal = std::fs::read(place.join(zone_store::journal::FILE)).unwrap();
    let again = keyed(135);
    assert!(
        again.starts_with("Err(AlreadyFailed") && again.contains("it has no journal"),
        "{again}"
    );
    let answer = manager.zones().checkpoint(
        &zone,
        (
            origin.clone(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(140),
    );
    assert_eq!(
        std::fs::read(&new).ok().as_deref(),
        Some(&b"a journal that a writer left"[..]),
        "{answer:?}"
    );
    assert_eq!(
        std::fs::read(place.join(zone_store::journal::FILE)).unwrap(),
        journal
    );
    let refused = match answer {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("not a refusal of the configuration: {other:?}"),
    };
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused
            .to_string()
            .contains("zone example-test is the local root"),
        "{refused}"
    );
}

/// Before the first replay of the process, a journal under the id of a local root that does not
/// read, here a directory at its place, holds no file of the local root: a change of its settings
/// lands, and so does its delete, with no word of a freeze or a thaw. A change of kind over it is
/// still refused. Break: the local root left to the freeze check, which refuses the change of its
/// settings as a zone whose journal does not say whether it is frozen.
#[test]
fn a_journal_that_does_not_read_holds_no_file_of_a_local_root() {
    let (dir, manager) = manager();
    write(&manager, "add-root", "root", LOCAL_ROOT).expect("one local root");
    let place = dir.path().join("state").join(crate::ZONES_DIR).join("root");
    std::fs::create_dir_all(place.join(zone_store::journal::FILE)).unwrap();
    // The process before its first replay, as the pass of a start finds it.
    manager
        .frozen_read
        .store(false, std::sync::atomic::Ordering::Release);
    let held = manager.files_held(&zone::ZoneId::new("root").unwrap());
    assert!(
        matches!(held, crate::command::zone_files::freeze::Held::Unread(_)),
        "{held:?}"
    );
    let meta = std::path::PathBuf::from("zones/root/zone.toml");
    let submit = |name: &str, payload: Payload, at: i64| {
        let command = Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager
            .submit(command, UnixSeconds::new(at))
            .map(|done| done.revision)
    };
    submit(
        "off",
        Payload::Set {
            path: meta.clone(),
            setting: String::from("enabled"),
            value: String::from("false"),
        },
        NOW + 10,
    )
    .expect("a change that keeps the local root");
    let to_primary = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: meta.clone(),
            content: String::from("name = \"example.test\"\nkind = \"primary\"\n"),
        },
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/root/records.zone"),
            content: String::from(
                "$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n",
            ),
        },
    ]);
    refusal(submit("to-primary", to_primary, NOW + 20));
    submit("delete-root", Payload::DeleteFile { path: meta }, NOW + 30).expect("its delete");
}
