//! The mark of a spent history across a restart. A
//! journal writer that finds no next serial inside the bound writes the mark before it publishes
//! its stop, and each start stops the apex of a marked row, whichever zone serves it, until a reset
//! with the server stopped.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

#[cfg(debug_assertions)]
use super::writers::fail_next;
use super::writers::{example, records_with_a};
use super::*;
use tadoru_core::UnixSeconds;

/// The last serial inside the bound from the first serial 1 of `example.test`.
const LAST: u32 = 1 << 31;

/// `example-test` at its last serial: its row raised to `LAST - 1`, then update `u1` serves
/// `LAST`, with the server running.
fn at_last() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = example();
    super::thaws::raise_row(&manager, "example.test", LAST - 1);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
        .unwrap();
    assert_eq!(served(&live, "example-test").0, LAST);
    (dir, manager, live)
}

/// Update `u2`, which finds no next serial and is refused.
fn spend(manager: &ConfigManager) {
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 20))
        .unwrap_err();
}

/// The mark of the row of `example.test` in the store of `dir`, with the server stopped.
fn mark_in(dir: &tempfile::TempDir) -> Option<i64> {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .spent_at
        .map(UnixSeconds::value)
}

/// The mark of the row of `example.test` that `manager` holds in memory.
fn mark_held(manager: &ConfigManager) -> Option<i64> {
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .rows
        .get(&wire("example.test"))
        .unwrap()
        .spent_at
        .map(UnixSeconds::value)
}

/// Delete `example-test` and make `b-test` at the same apex, with the records of [`at_last`] at the
/// same serial.
fn made_again(manager: &ConfigManager, now: i64) {
    let file = |id: &str, name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content,
    };
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    generation(
        manager,
        "b-at-x",
        Payload::Batch(vec![
            gone("zone.toml"),
            gone("records.zone"),
            file(
                "b-test",
                "zone.toml",
                String::from("name = \"example.test\"\nkind = \"primary\"\n"),
            ),
            file("b-test", "records.zone", records_with_a(LAST)),
        ]),
        now,
    );
}

/// An update that meets a spent history writes the mark, and the restart after it stops the zone
/// with `witness-bound`, names the reset, and logs the line of the bound. A zone made again at the
/// apex under another id stops too. The control: the same zone at its last serial with no refused
/// change has no mark, and serves after the restart, as a thaw to the last serial does (10f), and
/// so does the zone made again. Break: drop the write of the mark, and the restart serves.
#[cfg(debug_assertions)]
#[test]
fn a_spent_history_stops_its_apex_across_a_restart() {
    for spent in [true, false] {
        let (dir, manager, live) = at_last();
        if spent {
            spend(&manager);
        }
        drop((manager, live));
        assert_eq!(mark_in(&dir), spent.then_some(NOW + 20));
        let (dispatch, logs) = crate::testing::capture();
        let (manager, live, _witness, replayed) =
            tracing::dispatcher::with_default(&dispatch, || started(&dir, NOW + 100, |_| {}));
        replayed.unwrap();
        let lines = super::bound_lines(&logs());
        let stop = stop_in(&live, "example-test").unwrap();
        match spent {
            true => {
                let stop = stop.unwrap();
                assert!(stop.starts_with("witness-bound: "), "{stop}");
                assert!(
                    stop.contains("marks the history of example.test. spent")
                        && stop.contains("tadoru zone witness reset example.test"),
                    "{stop}"
                );
                assert_eq!(lines.len(), 1, "{lines:?}");
                super::holds_fields(
                    &lines[0],
                    &["zone=example-test", "first=1", "serial=2147483648"],
                );
            }
            false => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "example-test").0, LAST);
                assert_eq!(lines, Vec::<String>::new());
            }
        }
        made_again(&manager, NOW + 110);
        let again = stop_in(&live, "b-test").unwrap();
        assert_eq!(
            again
                .as_deref()
                .is_some_and(|reason| reason.starts_with("witness-bound: ")),
            spent,
            "{again:?}"
        );
    }
}

/// `tadoru zone witness reset` with the server stopped clears the mark: the next start serves the
/// zone, and the next update lands one serial past the last one, since the reset made that serial
/// the first. The control is the first test, where no reset leaves the zone stopped. Break: a
/// start that stops a row at its last serial with no mark.
#[cfg(debug_assertions)]
#[test]
fn a_reset_with_the_server_stopped_lifts_the_spent_history() {
    let (dir, manager, live) = at_last();
    spend(&manager);
    drop((manager, live));
    ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .witness()
        .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 50))
        .unwrap();
    assert_eq!(mark_in(&dir), None);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(NOW + 110))
        .unwrap();
    assert_eq!(served(&live, "example-test").0, LAST + 1);
}

/// A write of the mark that fails stops the zone for the rest of the process, with the line of a
/// failed write, and the rows read back. Where the write failed before its commit, no mark stands,
/// and the next start serves the zone. Where it committed and then failed, the rows read back hold
/// the mark, and the next start stops the zone. Break: no read back after the failed write, and
/// the rows held keep no mark that the store holds.
#[cfg(debug_assertions)]
#[test]
fn a_failed_write_of_the_mark_stops_the_zone_and_reads_the_rows_back() {
    for committed in [false, true] {
        let (dir, manager, live) = at_last();
        fail_next(&manager, committed);
        let (dispatch, logs) = crate::testing::capture();
        tracing::dispatcher::with_default(&dispatch, || spend(&manager));
        assert!(
            logs().contains("a write of the serial witness failed"),
            "{}",
            logs()
        );
        let stop = stop_in(&live, "example-test").unwrap().unwrap();
        assert!(stop.starts_with("witness-bound: "), "{stop}");
        assert_eq!(mark_held(&manager), committed.then_some(NOW + 20));
        drop((manager, live));
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        assert_eq!(stop.is_some(), committed, "committed {committed}: {stop:?}");
    }
}

/// A mark on a row with room, which only a hand edit of the file makes, stops its zone all the
/// same, with one warning that names the room and the line of the bound. The control: the same row
/// with no mark serves. Break: read a mark only where the row has no room.
#[cfg(debug_assertions)]
#[test]
fn a_mark_on_a_row_with_room_stops_its_zone_with_a_warning() {
    for marked in [true, false] {
        let (dir, manager, live) = example();
        drop((manager, live));
        if marked {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let held = row(&store.read_all().unwrap(), "example.test")
                .unwrap()
                .clone();
            store
                .write_row_as_is(&WitnessRow {
                    spent_at: Some(UnixSeconds::new(NOW)),
                    ..held
                })
                .unwrap();
        }
        let (dispatch, logs) = crate::testing::capture();
        let (_manager, live, _witness, replayed) =
            tracing::dispatcher::with_default(&dispatch, || started(&dir, NOW + 100, |_| {}));
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        assert_eq!(
            logs().contains("and its row has room"),
            marked,
            "{}",
            logs()
        );
        assert_eq!(super::bound_lines(&logs()).len(), usize::from(marked));
        match marked {
            true => assert!(
                stop.as_deref()
                    .is_some_and(|stop| stop.starts_with("witness-bound: ")),
                "{stop:?}"
            ),
            false => assert_eq!(stop, None),
        }
    }
}

/// The stop of a spent history that the start reads from the store holds the apex, and no zone id.
/// The static zone `lab.test` has the mark on its row. After the restart, a generation that changes
/// another file keeps the zone stopped, and a generation that moves the id `lab-test` to another
/// apex serves it there. The control of the first test holds too: a new id at the marked apex
/// stops. Break: keep the stop by the id of the zone that the start stopped, which stops
/// `other.test`.
#[cfg(debug_assertions)]
#[test]
fn a_spent_history_holds_its_apex_and_not_the_zone_id() {
    let dir = super::freeze::seeded_pair();
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    store
        .write_row_as_is(&WitnessRow {
            spent_at: Some(UnixSeconds::new(NOW)),
            ..held
        })
        .unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let bound = |live: &Live| {
        stop_in(live, "lab-test")
            .flatten()
            .is_some_and(|stop| stop.starts_with("witness-bound: "))
    };
    assert!(bound(&live));
    generation(
        &manager,
        "note",
        crate::command::journal::updates::tests::note(),
        NOW + 110,
    );
    assert!(bound(&live), "an unchanged apex stays stopped");
    let file = |name: &str| std::path::PathBuf::from(format!("zones/lab-test/{name}"));
    generation(
        &manager,
        "elsewhere",
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: file("zone.toml"),
                content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
            },
            Payload::ReplaceFile {
                path: file("records.zone"),
                content: super::generation::records_at("other.test", 7, 9),
            },
        ]),
        NOW + 120,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 7);
}

/// Where the write of the mark fails and the rows do not read back either, the zone stops with one
/// reason, the spent history and the failed read together, and a generation keeps that reason word
/// for word. The control: where the rows read back, the reason is the spent history alone, and a
/// generation keeps it too. Break: two stops with two ways out, which a generation flips.
#[cfg(debug_assertions)]
#[test]
fn a_spent_zone_keeps_one_reason_when_its_rows_do_not_read_back() {
    for unread in [true, false] {
        let (_dir, manager, live) = at_last();
        fail_next(&manager, false);
        if unread {
            manager
                .witness_lock()
                .as_ref()
                .unwrap()
                .store
                .fail_next_read();
        }
        spend(&manager);
        let stop = stop_in(&live, "example-test").unwrap().unwrap();
        assert!(stop.starts_with("witness-bound: "), "{stop}");
        assert_eq!(stop.contains("did not read back"), unread, "{stop}");
        generation(
            &manager,
            "note",
            crate::command::journal::updates::tests::note(),
            NOW + 30,
        );
        assert_eq!(
            stop_in(&live, "example-test").unwrap().as_deref(),
            Some(stop.as_str()),
            "unread {unread}"
        );
    }
}

/// Where the write of the mark and the read back both fail, the one reason holds the apex, and no
/// zone id. A generation that changes another file keeps that reason word for word. A generation
/// that deletes `example-test` and makes `b-test` at the spent apex stops `b-test` with it, and
/// `example-test` made again at another apex serves. Break: the stop by the zone id, which lets
/// `b-test` serve.
#[cfg(debug_assertions)]
#[test]
fn a_spent_zone_whose_rows_do_not_read_back_holds_its_apex() {
    let (_dir, manager, live) = at_last();
    fail_next(&manager, false);
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_read();
    spend(&manager);
    let stop = stop_in(&live, "example-test").unwrap().unwrap();
    assert!(
        stop.starts_with("witness-bound: ") && stop.contains("did not read back"),
        "{stop}"
    );
    generation(
        &manager,
        "note",
        crate::command::journal::updates::tests::note(),
        NOW + 30,
    );
    assert_eq!(
        stop_in(&live, "example-test").unwrap().as_deref(),
        Some(stop.as_str())
    );
    made_again(&manager, NOW + 40);
    assert_eq!(
        stop_in(&live, "b-test").unwrap().as_deref(),
        Some(stop.as_str())
    );
    let file = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "elsewhere",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: file("zone.toml"),
                content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
            },
            Payload::CreateFile {
                path: file("records.zone"),
                content: super::generation::records_at("other.test", 7, 9),
            },
        ]),
        NOW + 50,
    );
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    assert_eq!(served(&live, "example-test").0, 7);
}
