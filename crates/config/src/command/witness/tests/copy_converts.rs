//! A convert of a secondary that holds a copy, and of a primary into a secondary, with the serial
//! witness held: the promotion reads the copy of the book under the lock of the applier, takes out
//! the ZONEMD of its apex, and meets the gate as a new zone; a copy that expired or that the witness
//! stopped is promoted past the row; the reader of a zone file judges the records; a primary made
//! a secondary keeps its row; and a promotion moves to a new id under a trace of a journal.

use tadoru_core::Revision;
use zone::zonemd::HashAlgorithm;

use super::copies::*;
use super::*;
use crate::command::convert::{ConvertZone, Target};
use crate::command::copies::{CopyExpired, LoadRefused};

/// The convert of the zone `copy-test` into `target`, at the new id `to` where one is named, with
/// the files that the running revision records for it and no records: a promotion takes those of
/// the copy, and a secondary holds none.
fn convert_of(manager: &ConfigManager, target: Target, to: Option<&str>) -> Payload {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let files = record
        .manifest
        .iter()
        .map(|entry| entry.path.clone())
        .filter(|path| path.starts_with("zones/copy-test"))
        .collect();
    Payload::ConvertZone(ConvertZone {
        zone: copy_id(),
        to: to.map(|to| zone::ZoneId::new(to).unwrap()),
        target,
        records: None,
        files,
    })
}

fn to_primary() -> Target {
    Target::Primary { serial: None }
}

/// Submit `payload` as the command `name` at `now`.
fn submitted(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) -> Result<Revision, CommandError> {
    manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(now),
        )
        .map(|applied| applied.revision)
}

/// The text of the file `name` of the zone `id` in the running revision, or `None`.
fn file_of(manager: &ConfigManager, id: &str, name: &str) -> Option<String> {
    let revision = manager.generations.current().unwrap().unwrap();
    let path = std::path::Path::new("zones").join(id).join(name);
    manager
        .file_of(revision, &path)
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

/// Whether `live` serves the zone `id` as a secondary.
fn is_secondary(live: &Live, id: &str) -> bool {
    live.load()
        .secondaries
        .iter()
        .any(|held| held.as_str() == id)
}

/// What the row of command `name` says that it changed, by file.
fn changed_files(manager: &ConfigManager, name: &str) -> Vec<(String, settings::changes::Change)> {
    let recorded = manager
        .control
        .get(&crate::command::tests::id(name))
        .unwrap()
        .unwrap();
    let changes =
        settings::changes::Changes::from_text(recorded.changes.as_deref().unwrap()).unwrap();
    changes
        .files
        .into_iter()
        .map(|file| (file.file.display().to_string(), file.change))
        .collect()
}

/// One set that the primary sent at two lifetimes, which the zone of the copy holds at the lowest.
const MIXED: &str = "www.copy.test. 300 IN A 192.0.2.80\nwww.copy.test. 600 IN A 192.0.2.81\n";

/// A copy with no ZONEMD that the gate judges `Same` is promoted with nothing moved: the new
/// `records.zone` reads to the zone of the copy, its set at one lifetime; the zone serves as a
/// primary at the serial and the digest of the copy; the row stays as it was; the row of the
/// command names the new `records.zone` as added; and a restart serves the same. Break: the
/// records built from `Copy::received()` with the lifetimes as sent, which the reader of a zone
/// file refuses as a set at two lifetimes, so the convert is a 422. The export of the set in place
/// of the book gives the same records for a healthy copy, so the copies that expired or that the
/// witness stopped hold that break.
#[test]
fn a_promotion_that_the_gate_judges_same_moves_nothing() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(7, MIXED), NOW + 200).unwrap();
    let row = held_row(&manager).unwrap();
    let digest = manager.zones().held_copy(&copy_id()).unwrap().digest();
    submitted(
        &manager,
        "promote",
        convert_of(&manager, to_primary(), None),
        NOW + 300,
    )
    .unwrap();
    let text = file_of(&manager, "copy-test", "records.zone").expect("records.zone");
    let set: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("192.0.2.8"))
        .collect();
    assert_eq!(set.len(), 2, "{text}");
    assert!(set.iter().all(|line| !line.contains("600")), "{text}");
    assert_eq!(served(&live, "copy-test"), (7, digest.octets()));
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert!(!is_secondary(&live, "copy-test"));
    assert_eq!(held_row(&manager).as_ref(), Some(&row));
    let meta: toml::Table = file_of(&manager, "copy-test", "zone.toml")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(meta["kind"].as_str(), Some("primary"));
    assert!(!meta.contains_key("primaries"), "{meta:?}");
    let changed = changed_files(&manager, "promote");
    assert!(
        changed.contains(&(
            String::from("zones/copy-test/records.zone"),
            settings::changes::Change::Added
        )),
        "{changed:?}"
    );
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(served(&live, "copy-test"), (7, digest.octets()));
    assert_eq!(held_row(&manager).as_ref(), Some(&row));
}

/// A copy that expired is promoted: the book keeps it beside the stopped zone, and the primary
/// serves its records. Break: the step reads the zone of the set, which holds the SOA of a stopped
/// zone alone, or refuses a zone that the set holds stopped.
#[test]
fn an_expired_copy_is_promoted() {
    let (_dir, manager, live) = secondary();
    load(
        &manager,
        copy_of(7, "www.copy.test. 300 IN A 192.0.2.80\n"),
        NOW + 200,
    )
    .unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    assert!(stop_in(&live, "copy-test").unwrap().is_some());
    submitted(
        &manager,
        "promote",
        convert_of(&manager, to_primary(), None),
        NOW + 300,
    )
    .unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    let text = file_of(&manager, "copy-test", "records.zone").unwrap();
    assert!(text.contains("192.0.2.80"), "{text}");
    assert_eq!(served(&live, "copy-test").0, 7);
}

/// A secondary that verifies its copies by ZONEMD loads a copy whose apex ZONEMD verifies. Its
/// promotion takes the ZONEMD out of `records.zone`, the gate moves the serial past the row, which
/// moves to it, and the new `zone.toml` holds no `zonemd`. Break: the ZONEMD of the apex kept,
/// which leaves it in the records of the primary with the serial unmoved.
#[test]
fn a_promotion_takes_out_the_zonemd_of_the_copy() {
    let (_dir, manager, live) = secondary();
    generation(
        &manager,
        "verify",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nzonemd = \"verify\"\n"),
        NOW + 150,
    );
    let www = "www.copy.test. 300 IN A 192.0.2.9\n";
    let copy = super::copy_zonemd::digested(www, HashAlgorithm::Sha384, true);
    load(&manager, copy, NOW + 200).unwrap();
    assert_eq!(held_row(&manager).unwrap().serial.value(), 5);
    submitted(
        &manager,
        "promote",
        convert_of(&manager, to_primary(), None),
        NOW + 300,
    )
    .unwrap();
    let text = file_of(&manager, "copy-test", "records.zone").unwrap();
    assert!(!text.contains("ZONEMD"), "{text}");
    let (serial, _) = served(&live, "copy-test");
    assert!(
        dns_proto::Serial::new(serial).is_ahead_of(dns_proto::Serial::new(5)),
        "{serial}"
    );
    assert_eq!(held_row(&manager).unwrap().serial.value(), serial);
    let meta = file_of(&manager, "copy-test", "zone.toml").unwrap();
    assert!(!meta.contains("zonemd"), "{meta}");
}

/// A copy whose NS target is an alias loads, and its promotion is refused by the reader of a zone
/// file with its words, writes nothing, and the secondary still serves its copy. With a new id the
/// refusal names the `records.zone` of the new id. Breaks: a step that writes the SOA and the NS of
/// the copy alone where the reader refuses, which lands; and the path of the refusal under the old
/// id.
#[test]
fn a_promotion_that_the_reader_of_a_zone_file_refuses_is_invalid_configuration() {
    let (_dir, manager, live) = secondary();
    let alias =
        "copy.test. 300 IN NS alias.copy.test.\nalias.copy.test. 300 IN CNAME ns.copy.test.\n";
    load(&manager, copy_of(7, alias), NOW + 200).unwrap();
    let before = manager.generations.current().unwrap().unwrap();
    let refused = submitted(
        &manager,
        "promote",
        convert_of(&manager, to_primary(), None),
        NOW + 300,
    );
    match &refused {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(error.rule, None, "{error}");
            assert!(error.to_string().contains("alias"), "{error}");
            assert!(
                error.file.ends_with("zones/copy-test/records.zone"),
                "{error:?}"
            );
        }
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
    let moved = submitted(
        &manager,
        "promote-moved",
        convert_of(&manager, to_primary(), Some("copy-two")),
        NOW + 310,
    );
    match &moved {
        Err(CommandError::Invalid(error)) => assert!(
            error.file.ends_with("zones/copy-two/records.zone"),
            "{error:?}"
        ),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
    assert_eq!(manager.generations.current().unwrap().unwrap(), before);
    assert!(is_secondary(&live, "copy-test"));
    assert_eq!(standing(&manager, &live).0, Some((7, None)));
}

/// A primary at serial 10 that writes `query_from` and `notify`, made a secondary at its id, keeps
/// both keys and the row of its apex, also after a restart: the zone has no copy, a copy at 9 is
/// refused as behind the row and nothing is published, and a copy at 11 loads. Break: the convert
/// deletes the row of the apex, so the copy at 9 loads.
#[test]
fn a_primary_made_a_secondary_refuses_a_copy_behind_its_row() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live) = start(&dir, NOW + 100);
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/copy-test/{name}")),
        content: content.to_owned(),
    };
    generation(
        &manager,
        "primary",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"copy.test\"\nkind = \"primary\"\nquery_from = [\"192.168.0.0/16\"]\n\
                 notify = [\"192.0.2.53\"]\n",
            ),
            file(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. (10 3600 600 604800 300)\n\
                 @ IN NS ns.copy.test.\nns IN A 192.0.2.5\n",
            ),
        ]),
        NOW + 110,
    );
    assert_eq!(held_row(&manager).unwrap().serial.value(), 10);
    let secondary = Target::Secondary {
        primaries: vec![String::from("192.0.2.53")],
    };
    submitted(
        &manager,
        "demote",
        convert_of(&manager, secondary, None),
        NOW + 120,
    )
    .unwrap();
    let meta: toml::Table = file_of(&manager, "copy-test", "zone.toml")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        meta.contains_key("query_from") && meta.contains_key("notify"),
        "{meta:?}"
    );
    drop(manager);
    let (manager, live) = start(&dir, NOW + 150);
    assert!(is_secondary(&live, "copy-test"));
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(held_row(&manager).unwrap().serial.value(), 10);
    let behind = load(&manager, copy_of(9, ""), NOW + 200);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { .. })),
        "{behind:?}"
    );
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    load(&manager, copy_of(11, ""), NOW + 300).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((11, None)));
}

/// The row of `copy.test` on the disk of `dir` changed by `change`, with the server stopped.
#[cfg(debug_assertions)]
fn change_row(dir: &tempfile::TempDir, change: impl FnOnce(WitnessRow) -> WitnessRow) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let rows = store.read_all().unwrap();
    let row = row(&rows, "copy.test").unwrap().clone();
    store.write_row_as_is(&change(row)).unwrap();
}

/// A copy that the witness stopped at a start, its serial behind the row, is promoted with a serial
/// past the row, so no serial goes back, and the zone serves. Break: the step reads the zone of
/// the set, which a stop of the witness holds as its SOA alone.
#[cfg(debug_assertions)]
#[test]
fn a_promotion_of_a_copy_behind_its_row_moves_past_the_row() {
    let (dir, manager, _live) = secondary();
    load(
        &manager,
        copy_of(5, "www.copy.test. 300 IN A 192.0.2.80\n"),
        NOW + 200,
    )
    .unwrap();
    drop(manager);
    change_row(&dir, |row| WitnessRow {
        serial: Serial::new(7),
        ..row
    });
    let (manager, live) = start(&dir, NOW + 300);
    let stop = stop_in(&live, "copy-test").unwrap().unwrap();
    assert!(
        stop.starts_with(crate::command::copies::STOP_WITNESS_BEHIND),
        "{stop}"
    );
    submitted(
        &manager,
        "promote",
        convert_of(&manager, to_primary(), None),
        NOW + 400,
    )
    .unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    let (serial, _) = served(&live, "copy-test");
    assert!(
        dns_proto::Serial::new(serial).is_ahead_of(dns_proto::Serial::new(7)),
        "{serial}"
    );
    let text = file_of(&manager, "copy-test", "records.zone").unwrap();
    assert!(text.contains("192.0.2.80"), "{text}");
}

/// A promotion under a trace of a journal at the id of the secondary moves to a new id: the copy
/// of the old id becomes `zones/<new>/records.zone`, the trace stays under the old id, and the row
/// of the apex stays as it was. At the old id the promotion is `zone-journal`. Break: the copy read
/// from the book at the new id, which holds none, so the promotion is `zone-unloaded`.
#[test]
fn a_promotion_moves_to_a_new_id_under_a_trace() {
    let (_dir, manager, live) = secondary();
    load(
        &manager,
        copy_of(7, "www.copy.test. 300 IN A 192.0.2.80\n"),
        NOW + 200,
    )
    .unwrap();
    let row = held_row(&manager).expect("the row of the apex");
    let journal = manager.journal_path(&copy_id());
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, b"not a journal").unwrap();
    let refused = submitted(
        &manager,
        "at-id",
        convert_of(&manager, to_primary(), None),
        NOW + 300,
    );
    match &refused {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(
                error.rule,
                Some(settings::error::Rule::ZoneJournal),
                "{error}"
            );
        }
        other => panic!("not the refusal of a journal: {other:?}"),
    }
    submitted(
        &manager,
        "moved",
        convert_of(&manager, to_primary(), Some("copy-two")),
        NOW + 310,
    )
    .unwrap();
    let text = file_of(&manager, "copy-two", "records.zone").expect("the new records.zone");
    assert!(text.contains("192.0.2.80"), "{text}");
    assert_eq!(served(&live, "copy-two").0, 7);
    assert_eq!(stop_in(&live, "copy-test"), None);
    assert!(journal.exists());
    assert_eq!(held_row(&manager), Some(row));
}

/// Submit `payload` as the command `name` at `now` with a crash at `at`, which ends the manager,
/// then start again at `now + 50`.
fn crashed_then_started(
    dir: &tempfile::TempDir,
    manager: ConfigManager,
    at: crate::command::CrashBefore,
    payload: Payload,
    now: i64,
) -> (ConfigManager, Arc<Live>) {
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        submitted(&manager, "crashed", payload, now)
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came at {at:?}");
    drop(manager);
    start(dir, now + 50)
}

/// A secondary made a primary and a secondary again at its id, under other primaries, with the
/// deletion of its files that the refresh task asks for not run, starts after a restart with no
/// copy: the convert into a secondary deletes the copy of the first secondary before its stage,
/// though the row of the apex, which the copy matches, stays. A crash past that delete, before the
/// row says `staged` or before the flip, leaves no copy on the disk: the start serves the primary
/// with the records of the copy, or the new secondary with no copy, and the convert sent again
/// ends the same. Break: the convert keeps the copy, so the start judges it `Same` against the row
/// and serves the old copy at serial 7.
#[test]
fn a_secondary_made_again_at_its_id_starts_with_no_old_copy() {
    use crate::command::CrashBefore;
    let again = || Target::Secondary {
        primaries: vec![String::from("192.0.2.54")],
    };
    for crash in [None, Some(CrashBefore::Mark), Some(CrashBefore::Flip)] {
        let (dir, manager, live) = secondary();
        load(
            &manager,
            copy_of(7, "www.copy.test. 300 IN A 192.0.2.80\n"),
            NOW + 200,
        )
        .unwrap();
        submitted(
            &manager,
            "promote",
            convert_of(&manager, to_primary(), None),
            NOW + 300,
        )
        .unwrap();
        assert!(!is_secondary(&live, "copy-test"));
        assert_eq!(copy_on_disk(&manager), Some(7), "{crash:?}");
        let (manager, live) = match crash {
            None => (manager, live),
            Some(at) => {
                let payload = convert_of(&manager, again(), None);
                let (manager, live) = crashed_then_started(&dir, manager, at, payload, NOW + 400);
                assert_eq!(copy_on_disk(&manager), None, "{at:?}");
                match is_secondary(&live, "copy-test") {
                    true => assert_eq!(
                        stop_in(&live, "copy-test"),
                        Some(Some(String::from(zone::Zone::UNLOADED))),
                        "{at:?}"
                    ),
                    false => assert_eq!(served(&live, "copy-test").0, 7, "{at:?}"),
                }
                (manager, live)
            }
        };
        if !is_secondary(&live, "copy-test") {
            let payload = convert_of(&manager, again(), None);
            submitted(&manager, "again", payload, NOW + 500).unwrap();
        }
        assert_eq!(copy_on_disk(&manager), None, "{crash:?}");
        drop(manager);
        let (manager, live) = start(&dir, NOW + 600);
        assert!(is_secondary(&live, "copy-test"), "{crash:?}");
        assert_eq!(
            stop_in(&live, "copy-test"),
            Some(Some(String::from(zone::Zone::UNLOADED))),
            "{crash:?}"
        );
        assert!(manager.zones().held_copy(&copy_id()).is_none(), "{crash:?}");
        assert_eq!(copy_on_disk(&manager), None, "{crash:?}");
    }
}

/// The catalog zones `cat-test` and `old-cat`, as files of a revision.
fn catalogs() -> Vec<Payload> {
    [("cat-test", "cat.test"), ("old-cat", "oldcat.test")]
        .into_iter()
        .map(|(id, name)| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
            content: format!("name = \"{name}\"\nkind = \"catalog\"\n"),
        })
        .collect()
}

/// One catalog zone that a live pointer serves: its id, its members, and the serial and the digest
/// that it serves.
type Listed = (String, Vec<zone::catalog::Member>, (u32, [u8; 32]));

/// The members of each catalog zone that `live` serves, by the id of the catalog, and the serial
/// and the digest that the catalog serves.
fn listings(live: &Live) -> Vec<Listed> {
    let snapshot = live.load();
    let mut listed: Vec<_> = snapshot
        .catalog_members
        .iter()
        .map(|(id, catalog)| {
            let at = served(live, id.as_str());
            (id.as_str().to_owned(), catalog.members().to_vec(), at)
        })
        .collect();
    listed.sort_by(|one, other| one.0.cmp(&other.0));
    listed
}

/// The keys of a member of a catalog zone of this server that the tests hold, each set with its
/// keys in the order of the file: `catalog` alone, with each other key, and all four.
const MEMBER_SETS: [(&str, &[&str]); 5] = [
    ("catalog = \"cat-test\"\n", &["catalog"]),
    (
        "catalog = \"cat-test\"\ncatalog_groups = [\"red\"]\n",
        &["catalog", "catalog_groups"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_leaving = \"old-cat\"\n",
        &["catalog", "catalog_leaving"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_epoch = 2\n",
        &["catalog", "catalog_epoch"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_groups = [\"red\"]\ncatalog_leaving = \"old-cat\"\n\
         catalog_epoch = 2\n",
        &[
            "catalog",
            "catalog_groups",
            "catalog_leaving",
            "catalog_epoch",
        ],
    ),
];

/// A secondary that a catalog zone of this server lists, by each set of the keys of a member, is
/// promoted with its copy: the keys go over in `carried` and stay in `zone.toml` as they were, and
/// each catalog lists the member with the same label, groups and `coo`, at the same serial and
/// digest, so its row does not move; a restart serves the same. Breaks, each with the assert where
/// it fails. The old refusal of the keys of a member with a secondary back: the promotion is
/// `zone-kind`. The keys taken out of `goes_over`, or `catalog` alone kept: the promotion fails on
/// `carried`. The reader of a secondary that lists the member at a wrong epoch, which keeps
/// `carried` right: the listing after the promotion fails on its label and its serial.
#[test]
fn a_member_of_a_produced_catalog_is_promoted_and_keeps_its_label() {
    for (keys, named) in MEMBER_SETS {
        let (dir, manager, _live) = secondary();
        let mut files = catalogs();
        files.push(meta_with(&format!(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n{keys}"
        )));
        generation(&manager, "catalogs", Payload::Batch(files), NOW + 150);
        drop(manager);
        let (manager, live) = start(&dir, NOW + 160);
        load(&manager, copy_of(7, MIXED), NOW + 200).unwrap();
        let before = listings(&live);
        assert!(
            before.iter().any(|(id, members, _)| id == "cat-test"
                && members.iter().any(|member| *member.zone() == copy_apex())),
            "{keys}: {before:?}"
        );
        submitted(
            &manager,
            "promote",
            convert_of(&manager, to_primary(), None),
            NOW + 300,
        )
        .unwrap();
        let row = manager
            .control
            .get(&crate::command::tests::id("promote"))
            .unwrap()
            .unwrap();
        let lists = crate::command::convert::convert_lists(&row).unwrap();
        assert_eq!(lists.carried, *named, "{keys}");
        assert_eq!(lists.dropped, ["primaries"], "{keys}");
        let meta = file_of(&manager, "copy-test", "zone.toml").unwrap();
        for line in keys.lines() {
            assert!(meta.lines().any(|kept| kept == line), "{line}\n{meta}");
        }
        assert!(!is_secondary(&live, "copy-test"));
        assert_eq!(listings(&live), before, "{keys}");
        drop(manager);
        let (_manager, live) = start(&dir, NOW + 400);
        assert!(!is_secondary(&live, "copy-test"));
        assert_eq!(listings(&live), before, "{keys}: after a restart");
    }
}

/// A primary that a catalog zone of this server lists by the four keys of a member is made a
/// secondary with the witness held: each catalog keeps its listing, its serial and its digest,
/// also after a restart, and a copy of the member then loads with the listing as it was. Breaks,
/// each with the assert where it fails. The old refusal of the keys of a member with a secondary
/// back: the demotion is `zone-kind`. The keys taken out of `goes_over`, or `catalog` alone kept:
/// the demotion fails on `carried`. The reader of a secondary that lists the member at a wrong
/// epoch, which keeps `carried` right: the listing after the demotion fails on its label, its
/// serial and its digest.
#[test]
fn a_member_of_a_produced_catalog_made_a_secondary_keeps_the_serial_of_its_catalog() {
    let (keys, named) = MEMBER_SETS[4];
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live) = start(&dir, NOW + 100);
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/copy-test/{name}")),
        content: content.to_owned(),
    };
    let mut files = catalogs();
    files.push(file(
        "zone.toml",
        &format!("name = \"copy.test\"\nkind = \"primary\"\n{keys}"),
    ));
    files.push(file(
        "records.zone",
        "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. (10 3600 600 604800 300)\n\
         @ IN NS ns.copy.test.\nns IN A 192.0.2.5\n",
    ));
    generation(&manager, "primary", Payload::Batch(files), NOW + 110);
    let before = listings(&live);
    assert!(
        before.len() == 2
            && before
                .iter()
                .all(|(_, members, _)| members.iter().any(|member| *member.zone() == copy_apex())),
        "{before:?}"
    );
    let secondary = Target::Secondary {
        primaries: vec![String::from("192.0.2.53")],
    };
    submitted(
        &manager,
        "demote",
        convert_of(&manager, secondary, None),
        NOW + 120,
    )
    .unwrap();
    let row = manager
        .control
        .get(&crate::command::tests::id("demote"))
        .unwrap()
        .unwrap();
    let lists = crate::command::convert::convert_lists(&row).unwrap();
    assert_eq!(lists.carried, *named);
    assert!(is_secondary(&live, "copy-test"));
    assert_eq!(listings(&live), before);
    drop(manager);
    let (manager, live) = start(&dir, NOW + 150);
    assert!(is_secondary(&live, "copy-test"));
    assert_eq!(listings(&live), before, "after a restart");
    load(&manager, copy_of(11, ""), NOW + 300).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((11, None)));
    assert_eq!(listings(&live), before, "after the first copy");
}

/// A secondary with a signed copy is made no primary, whatever its chain, and also where it is
/// stopped or turned off: the convert is `zone-signed`, and no file changes. A copy with no
/// signature at a later serial permits it. Breaks: a convert that does not ask, and one that asks
/// the zone of the set, which holds nothing where the zone is off.
#[test]
fn a_signed_copy_is_not_promoted() {
    use zone::fixtures::{CopyChain, signed_copy};
    let nsec3 = CopyChain::Nsec3 {
        salt: Vec::new(),
        iterations: 0,
        named: true,
    };
    for (chain, state) in [
        (CopyChain::Nsec, "serves"),
        (nsec3.clone(), "serves"),
        (nsec3, "expired"),
        (CopyChain::Nsec, "off"),
    ] {
        let (_dir, manager, live) = secondary();
        let plain = copy_of(7, "");
        let records = signed_copy(plain.zone(), &[chain], 1);
        let signed = zone::copy::Copy::whole_signed(copy_id(), copy_apex(), records).unwrap();
        load(&manager, signed, NOW + 200).unwrap();
        match state {
            "expired" => {
                let held = manager.zones().held_copy(&copy_id()).unwrap();
                let expired = manager
                    .zones()
                    .expire_copy(&copy_id(), held.deadline().at());
                assert_eq!(expired, CopyExpired::Stopped);
            }
            "off" => generation(
                &manager,
                "off",
                meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nenabled = false\n"),
                NOW + 250,
            ),
            _ => {}
        }
        let before = manager.generations.current().unwrap();
        let promote = || convert_of(&manager, to_primary(), None);
        let refused = submitted(&manager, "promote", promote(), NOW + 300).unwrap_err();
        match refused {
            CommandError::Invalid(error) => {
                assert_eq!(error.rule, Some(settings::Rule::ZoneSigned), "{error}");
                assert_eq!(error.setting, None, "{error}");
            }
            other => panic!("{state}: {other}"),
        }
        assert_eq!(manager.generations.current().unwrap(), before, "{state}");
        assert!(is_secondary(&live, "copy-test"), "{state}");
        if state == "off" {
            continue;
        }

        // The primary took its signatures out and kept its serial: the signed copy stays.
        assert!(load(&manager, copy_of(7, ""), NOW + 400).is_err());
        assert!(submitted(&manager, "again", promote(), NOW + 500).is_err());
        load(&manager, copy_of(8, ""), NOW + 600).unwrap();
        submitted(&manager, "unsigned", promote(), NOW + 700).unwrap();
        assert_eq!(served(&live, "copy-test").0, 8);
        assert!(!is_secondary(&live, "copy-test"));
    }
}
