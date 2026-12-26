//! The writer of the times of the records of a frame: what each frame
//! writes, and the failures that send a zone unrepaired or stop the times.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use super::super::Payload;
use super::super::tests::{by_hand, id};
use super::start_tests::{example, known, ready, stored};
use super::*;
use crate::command::journal::updates::tests::{
    add, command, generation, journal, restarted, update,
};
use settings::live::Live;

/// The served record of `example.test` at `label` of type A, by the digest of its identity.
fn digest_of(live: &Live, label: &str) -> [u8; 32] {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    let record = zone
        .holds()
        .find(|record| record.name == name && record.record_type() == dns_proto::RecordType::A)
        .unwrap_or_else(|| panic!("no A record at {label}"));
    zone::RecordIdentity::of(record).octets()
}

/// The time of the row of `digest`, where the zone is known and holds it.
fn time_of(manager: &ConfigManager, digest: &[u8; 32]) -> Option<i64> {
    known(manager)?
        .rows
        .get(digest)
        .map(|timed| timed.at().value())
}

/// An update sets the row of the record it adds at the time of its frame, and the store holds it;
/// a restart with the point at the head loads it again. Breaks: stamp the rows with another time;
/// queue nothing in `serve_append`.
#[test]
fn an_update_sets_the_row_of_its_record_at_the_time_of_its_frame() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let digest = digest_of(&live, "a");
    assert_eq!(time_of(&manager, &digest), Some(200));
    let point = known(&manager).unwrap().point.unwrap();
    assert!(matches!(
        point.head,
        state::record_times::TimesHead::Journal { sequence: 1, .. }
    ));
    drop(manager);
    assert_eq!(
        stored(&dir)
            .unwrap()
            .rows
            .get(&digest)
            .map(|timed| timed.at()),
        Some(UnixSeconds::new(200))
    );
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        time_of(&manager, &digest),
        Some(200),
        "the start loads the rows"
    );
}

/// The delete of a record, as the sweep of aging will write it, deletes its row, and leaves the row
/// of another record. Break: drop the deletions of a frame.
#[test]
fn a_frame_that_deletes_a_record_deletes_its_row() {
    let (_dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    let (a, b) = (digest_of(&live, "a"), digest_of(&live, "b"));
    // The delete of every record of the set at `a`: class ANY, type A.
    let delete = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01a");
    manager
        .zones()
        .submit_update(command("u3", delete), UnixSeconds::new(220))
        .unwrap();
    let rows = known(&manager).unwrap();
    assert!(!rows.rows.contains_key(&a), "the deleted record has no row");
    assert_eq!(
        rows.rows.get(&b).map(|timed| timed.at()),
        Some(UnixSeconds::new(210))
    );
}

/// A frame of times alone, a refresh, of a record with no row writes no row: the time of a refresh
/// is not the time of a change. Break: write the diff of a
/// refresh as a change.
#[test]
fn a_refresh_of_a_record_with_no_row_writes_no_row() {
    let (_dir, manager, live) = ready();
    let snapshot = live.snapshot();
    let before = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    let ns = before
        .holds()
        .find(|record| record.record_type() == dns_proto::RecordType::A)
        .unwrap()
        .clone();
    let (change, after) = before
        .time_change(vec![(ns, zone::Refreshed::new(1_790_812_800))])
        .unwrap();
    let serial = before.soa().serial;
    let frame =
        zone::journal::Transaction::change(1, (serial, serial), 300, [0; 16], &change).unwrap();
    {
        let applying = manager.hold_applying().unwrap();
        applying
            .locked()
            .times_queue_frames(&example(), (before, &after), &[frame]);
    }
    assert!(known(&manager).unwrap().rows.is_empty(), "no row");
}

/// The fold of the changes of one zone in one lock takes each in order: a record set at one time,
/// at another lifetime later, then back, ends at the last time, though its ends are the same.
/// Break: keep the first entry of an identity.
#[test]
fn the_fold_of_one_lock_takes_each_change_in_order() {
    let row = |ttl, at| ([7; 32], Timed::new(ttl, Switch::On, at).unwrap());
    let rows = |set: Vec<TimedRow>, deleted: Vec<[u8; 32]>| TimedRows { set, deleted };
    let mut folded = Folded::default();
    folded.add(Pending::Rows(
        example(),
        rows(vec![row(300, UnixSeconds::new(10))], vec![]),
    ));
    folded.add(Pending::Rows(
        example(),
        rows(vec![row(600, UnixSeconds::new(20))], vec![]),
    ));
    folded.add(Pending::Rows(
        example(),
        rows(vec![row(300, UnixSeconds::new(30))], vec![]),
    ));
    assert_eq!(
        folded.rows.get(&[7; 32]).copied().flatten().map(Timed::at),
        Some(UnixSeconds::new(30))
    );
    folded.add(Pending::Rows(example(), rows(vec![], vec![[7; 32]])));
    assert_eq!(
        folded.rows.get(&[7; 32]).copied(),
        Some(None),
        "a later deletion wins"
    );
}

/// A freeze keeps every row, writes none, shares the rows, and moves the point. Breaks: queue
/// nothing for the freeze, and the zone is unrepaired; write every row again.
#[test]
fn a_freeze_keeps_every_row_and_writes_none() {
    // A zone with nothing past its base, so the freeze is a frame alone, with no checkpoint before
    // it; its rows are put in by hand.
    let (_dir, manager, _live) = ready();
    {
        let applying = manager.hold_applying().unwrap();
        let point = applying
            .locked()
            .built_view()
            .unwrap()
            .times_point(&example())
            .unwrap();
        applying.locked().zone_book().times_for_tests(|times| {
            let Mode::Ready(store) = &times.mode else {
                panic!("ready");
            };
            let rows = [(
                [7; 32],
                Timed::new(300, Switch::On, UnixSeconds::new(150)).unwrap(),
            )];
            store
                .write("example-test", TimesWrite::Whole { rows: &rows }, &point)
                .unwrap();
            times.zones.insert(
                example(),
                Known::Rows(Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::new(rows.into_iter().collect()),
                })),
            );
        });
    }
    let before = known(&manager).unwrap();
    ROWS_WRITTEN.with(|written| written.set(0));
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
    let after = known(&manager).expect("the zone stays known");
    assert!(
        Arc::ptr_eq(&before.rows, &after.rows),
        "the rows are shared"
    );
    assert_ne!(after.point, before.point, "the point moves");
    assert_eq!(
        ROWS_WRITTEN.with(std::cell::Cell::get),
        0,
        "no row is written"
    );
}

/// A write of the store that fails sends the zone unrepaired: no rows in memory, nothing written
/// for it after, and the change stands. The next start deletes the rows, and the zone starts with
/// none. Breaks: keep writing a zone that is unrepaired; leave it so at the start.
#[test]
fn a_write_that_fails_sends_the_zone_unrepaired() {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    // The record and the SOA, whose serial moved.
    let rows = known(&manager).unwrap().rows.len();
    assert_eq!(rows, 2);
    FAIL_WRITES.with(|fail| fail.set(true));
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    FAIL_WRITES.with(|fail| fail.set(false));
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "unrepaired"
    );
    assert_ne!(digest_of(&live, "b"), [0; 32], "control: the change stands");
    manager
        .zones()
        .submit_update(command("u3", add("c", 7)), UnixSeconds::new(220))
        .unwrap();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "it stays so"
    );
    drop(manager);
    let held = stored(&dir).unwrap();
    assert_eq!(held.rows.len(), rows, "nothing written after the failure");
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        known(&manager).as_deref(),
        Some(&KnownTimes::default()),
        "behind its head at the start"
    );
}

/// A panic in the drain, after it wrote one zone and before the next, stops the times, and the view
/// published after it holds none; the change it followed stands, and its writer answers as it
/// would. Breaks: let the panic reach the writer; keep the times going.
#[test]
fn a_panic_in_the_drain_stops_the_times_and_the_change_stands() {
    let (dir, manager, _live) = super::view_fixture::two_zones();
    PANIC_IN_DRAIN.with(|at| at.set(Some(1)));
    let answered = manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200));
    PANIC_IN_DRAIN.with(|at| at.set(None));
    assert!(answered.is_ok(), "{answered:?}");
    assert!(
        !manager.locked_for_tests(|locked| locked.times_ready()),
        "the times stop"
    );
    assert!(
        manager.locked_for_tests(|locked| locked.times_known(&example()).is_none()),
        "no zone keeps its times"
    );
    assert!(
        manager.view.load_full().unwrap().zones().is_ok(),
        "the next view is built again"
    );
    let frames = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(frames.transactions.len(), 1, "the frame is on the disk");
}

/// A writer that appended and queued nothing leaves the point behind the head, and the drain sends
/// the zone unrepaired: a writer that forgot its queue shows no time rather than a wrong one.
/// Break: move the point of such a zone.
#[test]
fn a_frame_that_queued_nothing_sends_the_zone_unrepaired() {
    let (_dir, manager, _live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    SKIP_QUEUE.with(|skip| skip.set(true));
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    SKIP_QUEUE.with(|skip| skip.set(false));
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None)
    );
}

/// A generation of the files of another zone keeps the times of this one: the point moves in its
/// revision alone. Break: send every zone that a generation passes unrepaired.
#[test]
fn a_generation_of_another_zone_keeps_the_times() {
    let (_dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let digest = digest_of(&live, "a");
    let create = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            create("zone.toml", "name = \"other.test\"\nkind = \"primary\"\n"),
            create(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n",
            ),
        ]),
        300,
    );
    assert_eq!(time_of(&manager, &digest), Some(200));
}

/// Frames whose zone before is a stopped stand-in, which holds none of the records of the zone,
/// give no rows: the zone is unrepaired, and no record takes the time of the frames. Break: diff
/// the stand-in, and every record of the zone takes their time.
#[test]
fn frames_from_a_stopped_stand_in_give_no_rows() {
    let (_dir, manager, live) = ready();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    let stand_in = zone
        .clone()
        .with_stopped(Arc::from("a stand-in, for a test"));
    let serial = zone.soa().serial;
    let frames = [
        zone::journal::Transaction::freeze(1, serial, 300, [0; 16]),
        zone::journal::Transaction::freeze(2, serial, 300, [0; 16]),
    ];
    {
        let applying = manager.hold_applying().unwrap();
        applying
            .locked()
            .times_queue_frames(&example(), (&stand_in, zone), &frames);
    }
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None)
    );
}

/// An update that writes its rows builds the view once: the drain builds it, and the publish takes
/// it up. Break: publish a view built again.
#[test]
fn an_update_that_writes_its_rows_builds_one_view() {
    let (_dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let built = || super::super::view::VIEWS_BUILT.with(std::cell::Cell::get);
    let before = built();
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    assert_eq!(built() - before, 1);
    assert_eq!(
        time_of(&manager, &digest_of(&live, "b")),
        Some(210),
        "control"
    );
}
