//! What a generation writes into the times of the records: the diff
//! of each zone that it changed at `received_at` of its command, the point of each zone that it
//! kept, and the rows of a zone that it made or dropped.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use super::super::Payload;
use super::super::tests::{
    ZONE_META, ZONE_RECORDS, by_hand, command as generation_of, id, replace,
};
use super::*;
use crate::command::journal::updates::tests::{add, command, generation, note, restarted, serving};
use settings::live::Live;

fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn ready() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    manager.zones().start_record_times_as_a_start();
    (dir, manager, live)
}

fn known(manager: &ConfigManager) -> Option<Arc<KnownTimes>> {
    manager.locked_for_tests(|locked| locked.times_known(&example()).flatten())
}

/// The digest of the A record at `label` of the zone that `live` serves, where it holds one.
fn digest_at(live: &Live, label: &str) -> Option<[u8; 32]> {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    let snapshot = live.snapshot();
    let zone = snapshot.zones.iter().find(|zone| zone.id() == &example())?;
    zone.holds()
        .find(|record| record.name == name && record.record_type() == dns_proto::RecordType::A)
        .map(|record| zone::RecordIdentity::of(record).octets())
}

fn time_at(manager: &ConfigManager, live: &Live, label: &str) -> Option<i64> {
    let digest = digest_at(live, label)?;
    known(manager)?
        .rows
        .get(&digest)
        .map(|timed| timed.at().value())
}

/// A generation that writes `records.zone` with `extra` after the records of the fixture.
fn records(manager: &ConfigManager, name: &str, extra: &str, now: i64) {
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        manager,
        name,
        replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}{extra}"),
        ),
        now,
    );
}

/// A hand edit takes `received_at` of its command, which the applier wrote from the moment it took
/// the edit, and not `finished_at`. Only the records it
/// changed take the time. Break: give the rows `finished_at`.
#[test]
fn a_hand_edit_takes_received_at_and_not_finished_at() {
    let (_dir, manager, live) = ready();
    FINISHED_LATER.with(|later| later.set(50));
    records(&manager, "edit", "h IN A 192.0.2.5\n", 300);
    FINISHED_LATER.with(|later| later.set(0));
    let row = manager.control.get(&id("edit")).unwrap().unwrap();
    assert_eq!(
        (row.received_at, row.finished_at),
        (UnixSeconds::new(300), Some(UnixSeconds::new(350))),
        "control"
    );
    assert_eq!(time_at(&manager, &live, "h"), Some(300));
    assert_eq!(
        time_at(&manager, &live, "ns"),
        None,
        "the record it kept has no row"
    );
}

/// A change of a setting keeps every row, shares them, and moves the point of each zone to the new
/// revision, in the store too. Breaks: write each zone
/// again; leave the point behind, and the next start proves nothing.
#[test]
fn a_change_of_a_setting_keeps_every_row() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let before = known(&manager).unwrap();
    generation(&manager, "note", note(), 300);
    let after = known(&manager).expect("the zone stays known");
    assert!(
        Arc::ptr_eq(&before.rows, &after.rows),
        "the rows are shared"
    );
    let revision = live.snapshot().revision;
    assert_eq!(after.point.unwrap().revision, revision);
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        time_at(&manager, &live, "a"),
        Some(200),
        "the start keeps the time"
    );
}

/// A checkpoint keeps every row, and its point, whose head is the files, is the point that the
/// next start finds. Break: take the head of the point from the head map of the
/// process, and the start proves nothing.
#[test]
fn a_checkpoint_keeps_every_row_across_a_restart() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .checkpoint(
            &example(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    let point = known(&manager).expect("known").point.unwrap();
    assert_eq!(
        point.head,
        state::record_times::TimesHead::Files,
        "the files hold the head"
    );
    assert_eq!(time_at(&manager, &live, "a"), Some(200));
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        time_at(&manager, &live, "a"),
        Some(200),
        "the start keeps it"
    );
}

/// A rollback is one change: the diff of the zone before it and after it, at its own time, so a
/// record that it brings back has the time of the rollback. Break: keep the time that the record
/// had before it went.
#[test]
fn a_rollback_takes_its_own_time() {
    let (_dir, manager, live) = ready();
    records(&manager, "with-h", "h IN A 192.0.2.5\n", 300);
    let with_h = live.snapshot().revision;
    records(&manager, "without-h", "", 310);
    assert_eq!(digest_at(&live, "h"), None, "control");
    manager
        .submit(
            generation_of("back", Payload::Rollback { to: with_h }),
            UnixSeconds::new(320),
        )
        .unwrap();
    assert_eq!(time_at(&manager, &live, "h"), Some(320));
}

/// A thaw is one change with its frame: the diff of the frozen zone and the zone that the thaw
/// imported, at the time of the thaw. Break: keep the zone of a generation that changed its
/// records.
#[test]
fn a_thaw_is_one_change_at_its_time() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    assert!(matches!(
        manager.zones().freeze(
            &example(),
            id("freeze-1"),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(300)
        ),
        Ok(crate::command::Freeze::Made(_))
    ));
    let path = dir.path().join("config/zones/example-test/records.zone");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("t IN A 192.0.2.6\n");
    let text = text.replacen("( 2 ", "( 3 ", 1);
    std::fs::write(&path, text).unwrap();
    let thawed = manager.zones().thaw(
        &example(),
        id("thaw-1"),
        (
            by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(310),
        crate::ThawSerial::Bump,
    );
    assert!(
        matches!(thawed, Ok(crate::command::Thaw::Made(_))),
        "{thawed:?}"
    );
    assert_eq!(time_at(&manager, &live, "t"), Some(310));
    assert_eq!(
        time_at(&manager, &live, "a"),
        Some(200),
        "a record it kept keeps its time"
    );
}

/// A deleted zone loses its rows and its point, in the store too; made again, it takes every row
/// at the time of the generation that made it, and none of the rows it had.
/// A deletion that fails sends the zone off. Breaks: keep the old rows; drop the zone from memory
/// alone on a failed deletion.
#[test]
fn a_deleted_zone_loses_its_rows() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let a = digest_at(&live, "a").unwrap();
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    let delete = || {
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ])
    };
    generation(&manager, "delete", delete(), 300);
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        None,
        "the zone went"
    );
    let start = state::state_file::open_at_start(&dir.path().join("state"), &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap();
    assert!(
        !start.zones.contains_key("example-test"),
        "the store dropped it"
    );
    drop(start);

    let create = |name: &str, content: &str| Payload::CreateFile {
        path: files(name),
        content: content.into(),
    };
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]),
        310,
    );
    let rows = known(&manager).unwrap();
    assert!(!rows.rows.contains_key(&a), "no row of the zone before");
    assert!(
        !rows.rows.is_empty()
            && rows
                .rows
                .values()
                .all(|timed| timed.at() == UnixSeconds::new(310))
    );

    FAIL_DELETES.with(|fail| fail.set(true));
    generation(&manager, "delete-again", delete(), 320);
    FAIL_DELETES.with(|fail| fail.set(false));
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "a failed deletion leaves it unrepaired"
    );
}

/// A primary turned stub loses its times, and a stub turned primary takes every row at the time of
/// its generation. Break: diff a stub as a zone of records.
#[test]
fn a_turn_to_a_stub_and_back() {
    let (_dir, manager, live) = ready();
    records(&manager, "with-h", "h IN A 192.0.2.5\n", 300);
    assert_eq!(time_at(&manager, &live, "h"), Some(300));
    let stub = "name = \"example.test\"\nkind = \"stub\"\n";
    let servers = "example.test. 300 IN NS ns.example.test.\nns.example.test. 300 IN A 192.0.2.9\n";
    generation(
        &manager,
        "stub",
        Payload::Batch(vec![
            replace("zones/example-test/zone.toml", stub),
            replace("zones/example-test/records.zone", servers),
        ]),
        310,
    );
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        None,
        "a stub has no times"
    );
    generation(
        &manager,
        "primary",
        Payload::Batch(vec![
            replace("zones/example-test/zone.toml", ZONE_META),
            replace(
                "zones/example-test/records.zone",
                &format!("{ZONE_RECORDS}h IN A 192.0.2.5\n"),
            ),
        ]),
        320,
    );
    assert_eq!(
        time_at(&manager, &live, "h"),
        Some(320),
        "every row at the turn back"
    );
}

/// A zone dropped and made again in one lock, with fewer records, is one transaction of its new
/// rows: the store never holds the zone with no point between them; and where that write fails, the
/// zone is unrepaired and the store keeps what it had, which the next start judges. Breaks: delete
/// the zone before its new rows in two transactions; fold a whole set as sets.
#[test]
fn a_zone_dropped_and_made_again_in_one_lock_is_one_write() {
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    let delete = || {
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ])
    };
    let create = || {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ])
    };
    let both = |manager: &ConfigManager, now: i64| {
        manager
            .apply_all(
                |_| {
                    Ok((
                        vec![
                            generation_of("drop", delete()),
                            generation_of("make", create()),
                        ],
                        (),
                    ))
                },
                now,
            )
            .unwrap();
    };
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let a = digest_at(&live, "a").unwrap();
    super::DELETES.with(|deletes| deletes.set(0));
    both(&manager, 300);
    assert_eq!(
        super::DELETES.with(std::cell::Cell::get),
        0,
        "no deletion of its own"
    );
    let rows = known(&manager).unwrap();
    assert!(!rows.rows.contains_key(&a), "no row of the zone before");
    assert!(
        rows.rows
            .values()
            .all(|timed| timed.at() == UnixSeconds::new(300))
    );
    drop(manager);
    let held = super::start_tests::stored(&dir).unwrap();
    assert!(!held.rows.contains_key(&a) && held.rows.len() == rows.rows.len());

    let (dir, manager, _live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let before = super::start_tests::stored(&dir).unwrap();
    FAIL_WRITES.with(|fail| fail.set(true));
    both(&manager, 300);
    FAIL_WRITES.with(|fail| fail.set(false));
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "unrepaired"
    );
    drop(manager);
    assert_eq!(
        super::start_tests::stored(&dir).unwrap().point,
        before.point,
        "kept as it was"
    );
}

/// A generation that writes its rows builds the view after it once: the drain and the publish take
/// up the view that the generation built for its versions. Break: build the view again for the
/// drain or the publish.
#[test]
fn a_generation_that_writes_its_rows_builds_one_view() {
    let (_dir, manager, live) = ready();
    let built = || super::super::view::VIEWS_BUILT.with(std::cell::Cell::get);
    let before = built();
    records(&manager, "edit", "h IN A 192.0.2.5\n", 300);
    assert_eq!(built() - before, 1);
    assert_eq!(time_at(&manager, &live, "h"), Some(300), "control");
}
