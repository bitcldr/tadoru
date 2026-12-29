//! A secondary catalog zone through the manager: a revision of the API and a hand edit that make
//! one, a restore, a change of records onto it, and the commands of the witness with the
//! server stopped, which see its copy as the copy of a secondary. Its members: a hand edit that
//! deletes the catalog and keeps them, and the reader of one secondary, which reads the catalog.

#[cfg(debug_assertions)]
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use tadoru_core::ChangeOrigin;

#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::submission;
#[cfg(debug_assertions)]
use crate::command::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
#[cfg(debug_assertions)]
use crate::command::tests::roots_of;
use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};
#[cfg(debug_assertions)]
use settings::live::Live;

const NOW: i64 = 1_791_374_400;

/// A secondary catalog zone of `example.test`, the name of the zone of the tests of the journal.
const CATALOG: &str = "name = \"example.test\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// A change through the API.
fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("operator"),
    }
}

/// Submit the command `name` from `origin` that writes `content` as the `zone.toml` of zone
/// `example-test`.
fn write(
    manager: &ConfigManager,
    name: &str,
    origin: ChangeOrigin,
    content: &str,
) -> Result<Revision, CommandError> {
    let command = Command {
        id: id(name),
        authority: crate::command::tests::word_of(&origin),
        acting: tadoru_core::Acting::server(),
        origin,
        revision: None,
        payload: Payload::CreateFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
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

/// Test 14 and test 15. A manager takes a revision with a secondary catalog zone, by a command of
/// the API and by a hand edit, and the set of the revision holds the zone unloaded, as a
/// secondary. A manager has no switch of the kind any more. Break: the refusal of the kind back in
/// the judge of a revision.
#[test]
fn a_revision_takes_a_secondary_catalog() {
    for origin in [api(), ChangeOrigin::Filesystem] {
        let (_dir, manager) = manager();
        let before = manager.generations.current().unwrap();
        let revision = write(&manager, "add", origin.clone(), CATALOG).expect("the kind is taken");
        assert_ne!(Some(revision), before);
        let snapshot = manager.snapshot_of(revision).unwrap();
        let zones = snapshot.zones.clone().check().unwrap();
        let zone = zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .expect("the zone is in the set");
        assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED), "{origin:?}");
    }
}

/// Test 16. The check of the set that a restore makes active takes a secondary catalog zone, and so
/// does the check of a generation of the history. Break: the refusal of the kind back in the check
/// of a set.
#[test]
fn a_restore_takes_a_secondary_catalog() {
    let meta = "zones/example-test/zone.toml";
    let files = [("node.toml", ""), ("server.toml", ""), (meta, CATALOG)];
    let root = std::path::Path::new("/staged");
    settings::check_set_of_running(root, &files).expect("a secondary catalog that a restore runs");
    settings::check_set_of_history(root, &files).expect("a secondary catalog in the history");
}

/// A manager that serves to a live pointer, with the secondary catalog zone
/// `example-test`.
#[cfg(debug_assertions)]
fn served() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    write(&manager, "made", api(), CATALOG).expect("a secondary catalog zone");
    (dir, manager, live)
}

/// Test 17. A change of records onto a secondary catalog zone is the stored
/// `422` `kind` of a secondary, also at a repeat of its key, and no journal file appears under
/// its id. Break: the word of the kind taken out of `says_secondary`, so the barrier of a writer of
/// a journal takes the zone for a primary.
#[cfg(debug_assertions)]
#[test]
fn a_record_change_onto_a_secondary_catalog_is_refused() {
    let (dir, manager, live) = served();
    assert!(
        live.snapshot()
            .secondaries
            .contains(&zone::ZoneId::new("example-test").unwrap())
    );
    let sent = submission("example-test", "k1", None, "op");
    let answer = |now: i64| match manager.zones().submit_record_change(
        &sent,
        &|| UnixSeconds::new(now),
        &|| true,
        &|| UnixSeconds::new(now),
    ) {
        RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) => stored,
        other => panic!("not a stored answer: {other:?}"),
    };
    let first = answer(NOW + 10);
    assert_eq!(first.status, 422);
    let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
    assert_eq!(value["rule"], "kind", "{value}");
    let detail = value["detail"].as_str().unwrap();
    assert!(detail.contains("secondary zone"), "{detail}");
    assert_eq!(answer(NOW + 20), first, "a repeat");
    let journal = crate::command::journal::updates::tests::journal(&dir);
    assert!(!journal.exists(), "{} appeared", journal.display());
}

/// Test 17a. The commands of the witness with the server stopped list the copy of a secondary
/// catalog zone as the copy of a secondary: `list` names the zone of a row at its apex, with no
/// copy on the disk. The control: the row of a primary names no copy. Break: the reader of the
/// kind in the witness commands back to the word `secondary` alone, and the list holds no copy.
#[cfg(debug_assertions)]
#[test]
fn the_witness_commands_list_the_copy_of_a_secondary_catalog() {
    let (dir, manager) = manager();
    let primary = Payload::Batch(vec![
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/home-arpa/zone.toml"),
            content: String::from("name = \"home.arpa\"\n"),
        },
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/home-arpa/records.zone"),
            content: String::from(crate::command::tests::ZONE_RECORDS)
                .replace("example.test", "home.arpa"),
        },
    ]);
    manager
        .submit(
            crate::command::tests::command("primary", primary),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    write(&manager, "catalog", api(), CATALOG).expect("a secondary catalog zone");
    drop(manager);
    // A start, which makes the witness and marks it in the ledger.
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 10))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 10)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    drop(manager);
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    for (apex, zone) in [("example.test", "example-test"), ("home.arpa", "home-arpa")] {
        let name = dns_proto::Name::from_text(apex).unwrap();
        store
            .write_row_as_is(&state::WitnessRow {
                apex: name.wire().to_ascii_lowercase(),
                first: dns_proto::Serial::new(5),
                serial: dns_proto::Serial::new(5),
                digest: None,
                digest_version: zone::ContentDigest::VERSION,
                state: state::WitnessState::Served,
                zone_id: Some(String::from(zone)),
                served_at: tadoru_core::UnixSeconds::new(NOW),
                max_expire: None,
                spent_at: None,
            })
            .unwrap();
    }
    drop(store);
    drop(state::Owner::take(&dir.path().join("state")).unwrap());
    let listed = crate::command::witness_list(&roots_of(&dir)).unwrap();
    let crate::command::WitnessListing::Read { copies, .. } = listed else {
        panic!("{listed:?}");
    };
    let copies = copies.expect("the running revision reads");
    let zones: Vec<&str> = copies.iter().map(|copy| copy.zone.as_str()).collect();
    assert_eq!(zones, vec!["example-test"], "{copies:?}");
    assert_eq!(
        copies[0].copy,
        Err(String::from("holds no copy on the disk")),
        "{copies:?}"
    );
}

/// The `zone.toml` of the secondary catalog zone `catalog`, whose `[member]` writes a bound.
const PARENT: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                      primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                      [member]\nmin_refresh = 900\n";

/// The `zone.toml` of a member of `catalog` at `name`, with `lines` after its member keys.
fn member_text(name: &str, lines: &str) -> String {
    format!(
        "name = {name:?}\nkind = \"secondary\"\nmember_of = \"catalog\"\nmember_label = \
         \"xcagvnti\"\n{lines}"
    )
}

/// The command `name` from `origin` with `payload`.
fn from(name: &str, origin: ChangeOrigin, payload: Payload) -> Command {
    Command {
        id: id(name),
        authority: crate::command::tests::word_of(&origin),
        acting: tadoru_core::Acting::server(),
        origin,
        revision: None,
        payload,
    }
}

/// The making of the file `path` with `content`.
fn made(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: String::from(content),
    }
}

/// The deletion of the file `path`.
fn gone(path: &str) -> Payload {
    Payload::DeleteFile {
        path: std::path::PathBuf::from(path),
    }
}

/// A revision of a manager with the kind on: the catalog `catalog` and its members `shop-a` and
/// `shop-b`, the first with primaries of its own.
fn with_members(manager: &ConfigManager) -> u64 {
    let batch = Payload::Batch(vec![
        made("zones/catalog/zone.toml", PARENT),
        made(
            "zones/shop-a/zone.toml",
            &member_text("a.partner.example", "primaries = [\"10.0.0.1\"]\n"),
        ),
        made(
            "zones/shop-b/zone.toml",
            &member_text("b.partner.example", ""),
        ),
    ]);
    (manager
        .submit(from("members", api(), batch), UnixSeconds::new(NOW))
        .expect("a catalog and its members")
        .revision)
        .value()
}

/// Test 30. A hand edit that deletes the `zone.toml` of a catalog and keeps its
/// members is refused at the first member, at `member_of`, and the revision in force stays. The
/// control: the same edit that deletes the members too lands. Break: the check of `member_of`
/// dropped, so the members read with their own files alone.
#[test]
fn a_hand_edit_that_deletes_a_catalog_and_leaves_its_members_is_refused() {
    let (_dir, manager) = manager();
    let before = with_members(&manager);
    let edit = Payload::Batch(vec![gone("zones/catalog/zone.toml")]);
    let answer = manager
        .submit(
            from("edit", ChangeOrigin::Filesystem, edit),
            UnixSeconds::new(NOW + 10),
        )
        .map(|done| done.revision);
    let refused = refusal(answer);
    assert_eq!(refused.setting.as_deref(), Some("member_of"), "{refused}");
    let said = refused.to_string();
    assert!(said.contains("zones/shop-a/zone.toml"), "{said}");
    assert!(
        said.contains("and this configuration holds no zone of that id"),
        "{said}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(before))
    );
    let edit = Payload::Batch(vec![
        gone("zones/catalog/zone.toml"),
        gone("zones/shop-a/zone.toml"),
        gone("zones/shop-b/zone.toml"),
    ]);
    let landed = manager
        .submit(
            from("all", ChangeOrigin::Filesystem, edit),
            UnixSeconds::new(NOW + 20),
        )
        .expect("the catalog with its members");
    assert_ne!(landed.revision, before);
}

/// Test 31. The reader of one secondary of a running revision reads its catalog too: a member with
/// primaries of its own keeps them and takes the `min_refresh` of `[member]` of its catalog, and
/// the answer is the member, not the catalog. The list of the refresh task holds the catalog and
/// both members, each with its own values. Break: the catalog read only for a member with no
/// primaries (the bound is then 300 seconds), or the find by id dropped (the answer is then the
/// catalog).
#[test]
fn the_reader_of_one_secondary_reads_its_catalog() {
    let (_dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    with_members(&manager);
    let snapshot = live.snapshot();
    let shop = zone::ZoneId::new("shop-a").unwrap();
    let found = manager
        .zones()
        .secondary(&snapshot, &shop)
        .expect("the files read")
        .expect("a secondary");
    assert_eq!(found.id(), &shop);
    let primaries: Vec<String> = found.primaries().iter().map(ToString::to_string).collect();
    assert_eq!(primaries, ["10.0.0.1:53"]);
    assert_eq!(
        found.bounds().min_refresh(),
        std::time::Duration::from_secs(900)
    );
    let all = manager
        .zones()
        .secondaries(&snapshot)
        .expect("the files read");
    let listed: Vec<(String, Vec<String>, u64)> = all
        .iter()
        .map(|secondary| {
            (
                secondary.id().to_string(),
                secondary
                    .primaries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                secondary.bounds().min_refresh().as_secs(),
            )
        })
        .collect();
    let one = |primary: &str| vec![String::from(primary)];
    let default = settings::zone_defaults::ZoneDefaults::default()
        .copy_bounds()
        .min_refresh()
        .as_secs();
    assert_eq!(
        listed,
        [
            (String::from("catalog"), one("192.0.2.53:53"), default),
            (String::from("shop-a"), one("10.0.0.1:53"), 900),
            (String::from("shop-b"), one("192.0.2.53:53"), 900),
        ]
    );
}

/// Test 27. A change of `[member]` in the catalog's `zone.toml` alone, and of
/// no file of a member, changes the member in force: the zone that the revision serves takes the
/// new `query_from`, and the reader of one secondary the new `min_refresh`. Break: the reader of
/// one secondary reads the catalog's file of the revision before.
#[test]
fn a_change_of_member_in_the_catalog_changes_its_members() {
    let (_dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    with_members(&manager);
    let changed = PARENT.replace(
        "[member]\nmin_refresh = 900\n",
        "[member]\nmin_refresh = 1200\nquery_from = [\"10.9.0.0/16\"]\n",
    );
    let payload = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/catalog/zone.toml"),
        content: changed,
    };
    manager
        .submit(from("member", api(), payload), UnixSeconds::new(NOW + 10))
        .expect("a change of [member]");
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "shop-b")
        .expect("the member is served");
    let nets: Vec<String> = zone
        .overrides()
        .query_from()
        .expect("the query_from of [member]")
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(nets, ["10.9.0.0/16"]);
    let shop = zone::ZoneId::new("shop-b").unwrap();
    let found = manager
        .zones()
        .secondary(&snapshot, &shop)
        .expect("the files read")
        .expect("a secondary");
    assert_eq!(
        found.bounds().min_refresh(),
        std::time::Duration::from_secs(1200)
    );
}

/// The reads of the record of a revision by one call of `read` on this thread.
fn record_reads<T>(read: impl FnOnce() -> T) -> (usize, T) {
    use crate::command::recorded_file::RECORD_READS;
    let before = RECORD_READS.get();
    let given = read();
    (RECORD_READS.get() - before, given)
}

/// The list of the refresh task reads the record of the revision once, for three secondaries and for
/// 23, two of them members that read the file of their catalog too. The reader of one secondary reads
/// it once, and a list with no secondary reads none. Each entry of the list is what the reader of one
/// gives. Break: a read of the record for each file.
#[test]
fn the_list_of_the_secondaries_reads_the_record_once() {
    let (_dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    let first = Payload::ReplaceFile {
        path: std::path::PathBuf::from("server.toml"),
        content: String::from("# one\n"),
    };
    manager
        .submit(from("first", api(), first), UnixSeconds::new(NOW - 1))
        .expect("a revision with no zone");
    let list = |count: usize, reads: usize| {
        let snapshot = live.snapshot();
        let (read, all) = record_reads(|| manager.zones().secondaries(&snapshot));
        let all = all.expect("the files read");
        assert_eq!((all.len(), read), (count, reads));
        for secondary in &all {
            let one = || manager.zones().secondary(&snapshot, secondary.id());
            let (read, one) = record_reads(one);
            let one = one.expect("the files read");
            assert_eq!(read, 1, "{}", secondary.id());
            assert_eq!(format!("{one:?}"), format!("{:?}", Some(secondary)));
        }
    };
    list(0, 0);
    with_members(&manager);
    list(3, 1);
    let more = (0..20)
        .map(|n| {
            let text = format!(
                "name = \"s{n}.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.7\"]\n"
            );
            made(&format!("zones/s{n}/zone.toml"), &text)
        })
        .collect();
    manager
        .submit(
            from("more", api(), Payload::Batch(more)),
            UnixSeconds::new(NOW + 10),
        )
        .expect("twenty more secondaries");
    list(23, 1);
}

/// The list holds each file to the one record that it read, with the words of [`ConfigManager::file_of`]:
/// a revision with no record, a file of other bytes than recorded, and a file that the record does not
/// name. A file of the record that is gone is refused too. Break: a file read with no look at the
/// record.
#[test]
fn the_list_of_the_secondaries_refuses_what_the_record_does_not_hold() {
    let (_dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    with_members(&manager);
    let snapshot = live.snapshot();
    let refused = |snapshot: &settings::live::Snapshot, id: &str| -> String {
        let path = std::path::PathBuf::from(format!("zones/{id}/zone.toml"));
        let by_file = manager.file_of(snapshot.revision, &path).unwrap_err();
        let by_list = manager.zones().secondaries(snapshot).unwrap_err();
        let crate::command::copies::LoadRefused::Revision(by_list) = by_list else {
            panic!("another refusal: {by_list}");
        };
        assert_eq!(by_list.to_string(), by_file.to_string());
        by_list.to_string()
    };

    let mut unknown = settings::live::Snapshot::clone(&snapshot);
    unknown.revision = Revision::new(snapshot.revision.value() + 1);
    let said = refused(&unknown, "catalog");
    assert!(said.contains("has no record of its revision"), "{said}");

    // A secondary that the snapshot names and the record does not, with a file in the generation.
    let zones = manager
        .generations
        .directory(snapshot.revision)
        .join("zones");
    let open = |path: &std::path::Path, mode| {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    open(&zones, 0o700);
    std::fs::create_dir(zones.join("aaa")).unwrap();
    std::fs::write(zones.join("aaa/zone.toml"), "name = \"a.example\"\n").unwrap();
    let mut other = settings::live::Snapshot::clone(&snapshot);
    let mut ids = settings::live::Snapshot::clone(&snapshot)
        .secondaries
        .as_ref()
        .clone();
    ids.insert(zone::ZoneId::new("aaa").unwrap());
    other.secondaries = std::sync::Arc::new(ids);
    let said = refused(&other, "aaa");
    assert!(said.contains("not in what was recorded for it"), "{said}");

    // The last one of the list, after files that read.
    let last = zones.join("shop-b/zone.toml");
    open(&last, 0o600);
    std::fs::write(&last, member_text("other.partner.example", "")).unwrap();
    let said = refused(&snapshot, "shop-b");
    assert!(said.contains("does not match what was recorded"), "{said}");
    open(&zones.join("shop-b"), 0o700);
    std::fs::remove_file(&last).unwrap();
    let said = refused(&snapshot, "shop-b");
    assert!(said.contains("zones/shop-b/zone.toml"), "{said}");
}

/// A member whose catalog has a `zone.toml` with other bytes than recorded, or none, is refused with
/// the words of [`ConfigManager::file_of`] for the file of the catalog. The list holds the member
/// alone, so no look at the catalog itself comes first. Break: a file of a catalog that does not
/// read counts as none.
#[test]
fn a_member_is_refused_for_the_damaged_file_of_its_catalog() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_dir, manager) = manager();
    let live = std::sync::Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(std::sync::Arc::clone(&live));
    with_members(&manager);
    let mut snapshot = settings::live::Snapshot::clone(&live.snapshot());
    snapshot.secondaries =
        std::sync::Arc::new(std::iter::once(zone::ZoneId::new("shop-b").unwrap()).collect());
    let list = || manager.zones().secondaries(&snapshot);
    assert_eq!(list().expect("the files read").len(), 1);

    let catalog = std::path::Path::new("zones/catalog/zone.toml");
    let there = manager
        .generations
        .directory(snapshot.revision)
        .join(catalog);
    let refused = || {
        let by_file = manager.file_of(snapshot.revision, catalog).unwrap_err();
        let crate::command::copies::LoadRefused::Revision(by_list) = list().unwrap_err() else {
            panic!("another refusal");
        };
        assert_eq!(by_list.to_string(), by_file.to_string());
        by_list.to_string()
    };
    let open = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    open(&there, 0o600);
    std::fs::write(&there, PARENT.replace("900", "901")).unwrap();
    let said = refused();
    assert!(said.contains("does not match what was recorded"), "{said}");
    open(there.parent().unwrap(), 0o700);
    std::fs::remove_file(&there).unwrap();
    let said = refused();
    assert!(said.contains("zones/catalog/zone.toml"), "{said}");
}
