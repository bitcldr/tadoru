//! The clean-up of the start: which rows it deletes, what a deletion that fails or runs out of time
//! leaves, and that no row of an older state comes back under the first write of a zone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::Payload;
use super::super::tests::{ZONE_META, ZONE_RECORDS, command as named, replace, roots_of};
use super::view_fixture::two_zones;
use super::*;
use crate::command::journal::book::times::testing::ModeSeen;
use crate::command::journal::updates::tests::{
    add, command, generation, journal, note, restarted, serving, warnings,
};
use settings::live::Live;
use std::path::PathBuf;

/// The identity of a row of no record, which only an older state of the zone left.
const OLD: [u8; 32] = [7; 32];

fn zone_id(id: &str) -> zone::ZoneId {
    zone::ZoneId::new(id).unwrap()
}

/// What the process knows of the times of zone `id`.
fn known(manager: &ConfigManager, id: &str) -> Option<Option<Arc<KnownTimes>>> {
    manager.locked_for_tests(|locked| locked.times_known(&zone_id(id)))
}

/// A zone that shows no time and writes none until the next start.
const UNREPAIRED: Option<Option<Arc<KnownTimes>>> = Some(None);

/// The zone `id` starts with no row and no point.
fn starts_empty(manager: &ConfigManager, id: &str) -> bool {
    known(manager, id) == Some(Some(Arc::default()))
}

/// Every time that the process knows of zone `id`, by the seconds, in order.
fn times(manager: &ConfigManager, id: &str) -> Vec<i64> {
    let rows = known(manager, id).flatten().expect("known");
    let mut times: Vec<i64> = rows.rows.values().map(|timed| timed.at().value()).collect();
    times.sort_unstable();
    times
}

/// Each zone of the store on the disk.
fn stored(
    dir: &tempfile::TempDir,
) -> std::collections::BTreeMap<String, state::record_times::ZoneTimes> {
    state::state_file::open_at_start(&dir.path().join("state"), &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
        .zones
}

fn row(digest: [u8; 32], at: i64) -> TimedRow {
    (
        digest,
        Timed::new(300, Switch::On, UnixSeconds::new(at)).unwrap(),
    )
}

/// Give each zone of `ids` the row [`OLD`] at 50, at the point of the view now, in the store and in
/// memory.
fn seed(manager: &ConfigManager, ids: &[&str]) {
    let applying = manager.hold_applying().unwrap();
    let view = applying.locked().built_view().unwrap();
    applying.locked().zone_book().times_for_tests(|times| {
        let Mode::Ready(store) = &times.mode else {
            panic!("the store is ready");
        };
        for id in ids {
            let point = view.times_point(&zone_id(id)).unwrap();
            let rows = [row(OLD, 50)];
            store
                .write(id, TimesWrite::Whole { rows: &rows }, &point)
                .unwrap();
            let known = KnownTimes {
                point: Some(point),
                rows: Arc::new(rows.into_iter().collect()),
            };
            times
                .zones
                .insert(zone_id(id), Known::Rows(Arc::new(known)));
        }
    });
}

/// Take the proof of zone `id` away: its point names a record that no revision has.
fn unprove(dir: &tempfile::TempDir, id: &str) {
    let changed = rusqlite::Connection::open(dir.path().join("state").join(state::publish::FILE))
        .unwrap()
        .execute(
            "UPDATE points SET record = zeroblob(32) WHERE zone = ?1",
            [id],
        )
        .unwrap();
    assert_eq!(changed, 1, "control: the store holds {id}");
}

/// The next start over `dir`, with the times judged.
fn started(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    let (manager, live, _replayed) = restarted(dir);
    manager.zones().start_record_times_as_a_start();
    (manager, live)
}

/// [`started`] where each deletion of the start fails.
fn started_with_failing_deletes(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    FAIL_DELETES.with(|fail| fail.set(true));
    let started = started(dir);
    FAIL_DELETES.with(|fail| fail.set(false));
    started
}

fn update(manager: &ConfigManager, label: &str, now: i64) {
    manager
        .zones()
        .submit_update(
            command(&format!("{label}-{now}"), add(label, 9)),
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// The records of the zone `<name>.test`.
fn records_of(name: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.{name}.test. admin.{name}.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.{name}.test.\nns IN A 192.0.2.2\n"
    )
}

/// The zone `<name>.test`, made by a generation.
fn make(name: &str) -> Payload {
    let create = |file: &str, content: String| Payload::CreateFile {
        path: PathBuf::from(format!("zones/{name}-test/{file}")),
        content,
    };
    Payload::Batch(vec![
        create(
            "zone.toml",
            format!("name = \"{name}.test\"\nkind = \"primary\"\n"),
        ),
        create("records.zone", records_of(name)),
    ])
}

fn drop_zone(name: &str) -> Payload {
    let delete = |file: &str| Payload::DeleteFile {
        path: PathBuf::from(format!("zones/{name}-test/{file}")),
    };
    Payload::Batch(vec![delete("zone.toml"), delete("records.zone")])
}

/// `example.test` made again with the files of the fixture.
fn make_example() -> Payload {
    let create = |file: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/example-test/{file}")),
        content: content.into(),
    };
    Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ])
}

/// A generation with the server stopped.
fn offline(dir: &tempfile::TempDir, name: &str, payload: Payload, now: i64) {
    ConfigManager::open(&roots_of(dir))
        .unwrap()
        .submit(named(name, payload), UnixSeconds::new(now))
        .unwrap();
}

/// After a failed write the zone shows nothing and its rows in the store do not change, whatever
/// changes in the same run. The next start deletes them, and a change after it has its time and no
/// other record has one. One more start shows the same. Breaks: let the drain write a zone that is
/// unrepaired; leave the zone unrepaired at the start; skip the deletion and write a delta first.
#[test]
fn a_failed_write_costs_the_times_until_the_next_start_alone() {
    let (dir, manager, _live) = two_zones();
    seed(&manager, &["example-test"]);
    update(&manager, "a", 200);
    let before = stored(&dir);
    FAIL_WRITES.with(|fail| fail.set(true));
    update(&manager, "b", 210);
    FAIL_WRITES.with(|fail| fail.set(false));
    assert_eq!(known(&manager, "example-test"), UNREPAIRED);
    update(&manager, "c", 220);
    generation(&manager, "note", note(), 230);
    assert_eq!(known(&manager, "example-test"), UNREPAIRED, "it stays so");
    assert_eq!(
        stored(&dir).get("example-test"),
        before.get("example-test"),
        "nothing is written after the failure"
    );
    drop(manager);

    let (manager, _live) = started(&dir);
    assert!(starts_empty(&manager, "example-test"));
    assert!(!stored(&dir).contains_key("example-test"));
    update(&manager, "d", 400);
    // The record and the SOA, whose serial moved.
    assert_eq!(times(&manager, "example-test"), [400, 400]);
    drop(manager);
    let (manager, _live) = started(&dir);
    assert_eq!(
        times(&manager, "example-test"),
        [400, 400],
        "one more start"
    );
}

/// The rows of a stopped zone, and of a zone that went with the server stopped, are gone after the
/// start. A zone beside them keeps its times. Break: delete only a zone that has a point in the
/// view.
#[test]
fn the_rows_of_a_stopped_zone_and_of_a_zone_that_went_are_deleted() {
    let (dir, manager, _live) = two_zones();
    generation(&manager, "third", make("third"), 160);
    update(&manager, "a", 200);
    seed(&manager, &["example-test", "other-test", "third-test"]);
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();
    offline(&dir, "drop-other", drop_zone("other"), 300);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "control: example.test is stopped"
    );
    assert_eq!(stored(&dir).len(), 3, "control: before the start judged");
    manager.zones().start_record_times_as_a_start();
    assert_eq!(stored(&dir).into_keys().collect::<Vec<_>>(), ["third-test"]);
    assert_eq!(times(&manager, "third-test"), [50], "the kept zone");
    assert!(starts_empty(&manager, "example-test"));
    assert_eq!(known(&manager, "other-test"), None);
}

/// Where the deletion fails, the zone shows no time and writes none in this process, and a zone
/// whose times the start proved works as before. The next start deletes the rows. Break: take a
/// deletion that failed as done.
#[test]
fn a_deletion_of_the_start_that_fails_waits_for_the_next_start() {
    let (dir, manager, _live) = two_zones();
    seed(&manager, &["example-test", "other-test"]);
    drop(manager);
    unprove(&dir, "example-test");
    let (manager, _live) = started_with_failing_deletes(&dir);
    assert_eq!(known(&manager, "example-test"), UNREPAIRED);
    let before = stored(&dir);
    update(&manager, "a", 300);
    assert_eq!(known(&manager, "example-test"), UNREPAIRED);
    assert_eq!(stored(&dir)["example-test"], before["example-test"]);
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "other-a",
        replace(
            "zones/other-test/records.zone",
            &format!("{}a IN A 192.0.2.9\n", records_of("other")),
        ),
        310,
    );
    assert_eq!(times(&manager, "other-test"), [50, 310], "the kept zone");
    drop(manager);
    let (manager, _live) = started(&dir);
    assert!(starts_empty(&manager, "example-test"));
    assert!(!stored(&dir).contains_key("example-test"));
    assert_eq!(times(&manager, "other-test"), [50, 310], "still kept");
}

/// The rows of a zone that the running revision does not hold stay where their deletion fails. A
/// generation that makes the zone again replaces all of them, in the store too. Break: make the
/// first write of a zone a delta.
#[test]
fn a_zone_made_again_over_rows_that_stayed_has_new_times_alone() {
    let (dir, manager, _live) = two_zones();
    seed(&manager, &["other-test"]);
    drop(manager);
    offline(&dir, "drop-other", drop_zone("other"), 300);
    let (manager, _live) = started_with_failing_deletes(&dir);
    assert_eq!(known(&manager, "other-test"), None);
    assert!(
        stored(&dir)["other-test"].rows.contains_key(&OLD),
        "control: the old row stays"
    );
    generation(&manager, "again", make("other"), 400);
    let new = times(&manager, "other-test");
    assert!(
        !new.is_empty() && new.iter().all(|at| *at == 400),
        "{new:?}"
    );
    drop(manager);
    let (manager, _live) = started(&dir);
    assert_eq!(times(&manager, "other-test"), new, "after a start");
}

/// A zone dropped and made again in one run. With no failure its records have the time of the
/// generation that made it, in two holds of the lock and in one. Where the deletion of the drop
/// fails, or a write failed before the drop, the new zone shows no time until the next start, which
/// deletes the old rows. Break: forget a zone that is unrepaired where a generation drops it.
#[test]
fn a_zone_dropped_and_made_again_in_one_run() {
    for case in [
        "two holds",
        "one hold",
        "the drop fails",
        "a write failed before",
    ] {
        let (dir, manager, _live) = two_zones();
        seed(&manager, &["example-test"]);
        if case == "a write failed before" {
            FAIL_WRITES.with(|fail| fail.set(true));
            update(&manager, "a", 200);
            FAIL_WRITES.with(|fail| fail.set(false));
        }
        DELETES.with(|deletes| deletes.set(0));
        if case == "one hold" {
            let both = || {
                vec![
                    named("drop", drop_zone("example")),
                    named("make", make_example()),
                ]
            };
            manager.apply_all(|_| Ok((both(), ())), 310).unwrap();
        } else {
            FAIL_DELETES.with(|fail| fail.set(case == "the drop fails"));
            generation(&manager, "drop", drop_zone("example"), 300);
            FAIL_DELETES.with(|fail| fail.set(false));
            generation(&manager, "make", make_example(), 310);
        }
        let deletes = DELETES.with(std::cell::Cell::get);
        assert_eq!(deletes, usize::from(case == "two holds"), "{case}");
        let shows = matches!(case, "two holds" | "one hold");
        if shows {
            let new = times(&manager, "example-test");
            assert!(!new.is_empty() && new.iter().all(|at| *at == 310), "{case}");
        } else {
            assert_eq!(known(&manager, "example-test"), UNREPAIRED, "{case}");
            crate::command::hand_edit::uncheck_hand_edits();
            let edited = format!("{ZONE_RECORDS}h IN A 192.0.2.77\n");
            generation(
                &manager,
                "edit",
                replace("zones/example-test/records.zone", &edited),
                320,
            );
            assert_eq!(known(&manager, "example-test"), UNREPAIRED, "{case}");
            assert!(
                stored(&dir)["example-test"].rows.contains_key(&OLD),
                "{case}: the old rows stay in the store"
            );
        }
        drop(manager);
        let (manager, _live) = started(&dir);
        if shows {
            let kept = times(&manager, "example-test");
            assert!(
                !kept.is_empty() && kept.iter().all(|at| *at == 310),
                "{case}"
            );
        } else {
            assert!(starts_empty(&manager, "example-test"), "{case}");
            assert!(!stored(&dir).contains_key("example-test"), "{case}");
        }
    }
}

/// Where the process serves no revision, the start has nothing to judge against: it deletes
/// nothing, writes nothing and leaves the times unavailable. Break: open the store with an empty
/// map.
#[test]
fn a_start_with_no_view_deletes_and_writes_nothing() {
    let (dir, manager, _live) = two_zones();
    seed(&manager, &["example-test", "other-test"]);
    drop(manager);
    unprove(&dir, "example-test");
    let before = stored(&dir);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.zones().start_record_times_as_a_start();
    let mode = manager.locked_for_tests(|locked| locked.zone_book().times_mode_for_tests());
    assert_eq!(mode, ModeSeen::Unavailable);
    generation(&manager, "note", note(), 300);
    assert_eq!(stored(&dir), before);
}

/// The start asks for no deletion once five seconds went by since the first: the zones that remain
/// show no time and write none, the start goes on, and the next start deletes their rows. Here the
/// second deletion passes the five seconds. Break: take the limit out.
#[test]
fn the_deletions_of_the_start_end_with_their_time() {
    let (dir, manager, live) = two_zones();
    generation(&manager, "third", make("third"), 160);
    let ids = ["example-test", "other-test", "third-test"];
    seed(&manager, &ids);
    let order: Vec<String> = live
        .snapshot()
        .zones
        .iter()
        .map(|zone| zone.id().as_str().to_owned())
        .filter(|id| ids.contains(&id.as_str()))
        .collect();
    assert_eq!(order.len(), 3, "control");
    drop(manager);
    ids.iter().for_each(|id| unprove(&dir, id));
    DELETE_TAKES.with(|takes| takes.set(Duration::from_secs(3)));
    CLOCK_AHEAD.with(|ahead| ahead.set(Duration::ZERO));
    let (manager, _live) = started(&dir);
    DELETE_TAKES.with(|takes| takes.set(Duration::ZERO));
    CLOCK_AHEAD.with(|ahead| ahead.set(Duration::ZERO));
    let last = order[2].as_str();
    assert!(starts_empty(&manager, &order[0]) && starts_empty(&manager, &order[1]));
    assert_eq!(known(&manager, last), UNREPAIRED);
    let left = stored(&dir);
    assert_eq!(left.keys().collect::<Vec<_>>(), [last]);
    generation(
        &manager,
        "drop-last",
        drop_zone(&last.replace("-test", "")),
        300,
    );
    assert_eq!(known(&manager, last), UNREPAIRED);
    assert_eq!(stored(&dir)[last], left[last], "nothing is written for it");
    drop(manager);
    let (_manager, _live) = started(&dir);
    assert!(
        !stored(&dir).contains_key(last),
        "the next start deletes it"
    );
}

/// A stopped zone goes after each zone that serves, also where it comes first in the snapshot. Here
/// the time ends with the first deletion, so the zone that serves is clean and its next change has
/// its time, and the stopped zone waits for the next start. The log names a cleaned zone only where
/// it serves. Breaks: delete in the order of the snapshot; warn of each cleaned zone.
#[test]
fn the_zones_that_serve_are_cleaned_before_a_stopped_zone() {
    let (dir, manager, _live) = two_zones();
    update(&manager, "a", 200);
    seed(&manager, &["example-test", "other-test"]);
    drop(manager);
    unprove(&dir, "other-test");
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();

    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "control: example.test is stopped"
    );
    let order: Vec<String> = live
        .snapshot()
        .zones
        .iter()
        .map(|zone| zone.id().as_str().to_owned())
        .filter(|id| ["example-test", "other-test"].contains(&id.as_str()))
        .collect();
    assert_eq!(order, ["example-test", "other-test"], "control");
    DELETE_TAKES.with(|takes| takes.set(CLEAN_FOR));
    CLOCK_AHEAD.with(|ahead| ahead.set(Duration::ZERO));
    let named = warnings("have no proof", || {
        manager.zones().start_record_times_as_a_start();
    });
    DELETE_TAKES.with(|takes| takes.set(Duration::ZERO));
    CLOCK_AHEAD.with(|ahead| ahead.set(Duration::ZERO));
    assert_eq!(named, 1, "the zone that serves");
    assert!(starts_empty(&manager, "other-test"));
    assert_eq!(known(&manager, "example-test"), UNREPAIRED);
    assert_eq!(
        stored(&dir).into_keys().collect::<Vec<_>>(),
        ["example-test"]
    );
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "other-a",
        replace(
            "zones/other-test/records.zone",
            &format!("{}a IN A 192.0.2.9\n", records_of("other")),
        ),
        310,
    );
    assert_eq!(times(&manager, "other-test"), [310], "its next change");
    drop(manager);

    let (manager, _live, _replayed) = restarted(&dir);
    let named = warnings("have no proof", || {
        manager.zones().start_record_times_as_a_start();
    });
    assert_eq!(named, 0, "a stopped zone is not named");
    assert!(starts_empty(&manager, "example-test"));
    assert!(!stored(&dir).contains_key("example-test"));
}

/// A deletion that fails ends the deletions of the start, so a store that does not answer holds
/// the start once. Break: go on after a failure.
#[test]
fn the_deletions_of_the_start_end_at_the_first_that_fails() {
    let (dir, manager, _live) = two_zones();
    seed(&manager, &["example-test", "other-test"]);
    drop(manager);
    unprove(&dir, "example-test");
    unprove(&dir, "other-test");
    FAILED_DELETES.with(|failed| failed.set(0));
    let (manager, _live) = started_with_failing_deletes(&dir);
    assert_eq!(FAILED_DELETES.with(std::cell::Cell::get), 1);
    assert_eq!(known(&manager, "example-test"), UNREPAIRED);
    assert_eq!(known(&manager, "other-test"), UNREPAIRED);
}

/// A start with nothing stored for a zone deletes nothing and logs nothing for it, as a new server
/// does. Break: count a zone with nothing stored as one with no proof.
#[test]
fn a_zone_with_nothing_stored_takes_no_deletion() {
    let (_dir, manager, _live) = serving();
    DELETES.with(|deletes| deletes.set(0));
    manager.zones().start_record_times_as_a_start();
    assert_eq!(DELETES.with(std::cell::Cell::get), 0);
    assert!(starts_empty(&manager, "example-test"));
}
