//! The serve gate of a generation.

use super::*;
use dns_proto::Serial;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The files of a zone `id` at `apex` with serial `serial`, and the host `ns` at
/// `192.0.2.<host>`, as one batch that makes it.
pub(super) fn zone_files(id: &str, apex: &str, serial: u32, host: u8) -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content,
    };
    Payload::Batch(vec![
        file(
            "zone.toml",
            format!("name = \"{apex}\"\nkind = \"primary\"\n"),
        ),
        file("records.zone", records_at(apex, serial, host)),
    ])
}

/// The records of `apex` at `serial`, with the host `ns` at `192.0.2.<host>`.
pub(in crate::command) fn records_at(apex: &str, serial: u32, host: u8) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ({serial} 3600 600 604800 300)\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.{host}\n"
    )
}

/// A change of the records of `lab-test` to `text`, as a hand edit makes it.
pub(in crate::command) fn replaced(text: String) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/lab-test/records.zone"),
        content: text,
    }
}

/// A started server whose witness holds `lab.test` at its first and last serial `serial`, with
/// the manager that holds the witness.
pub(in crate::command) fn running(serial: u32) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "lab", serial, 110);
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(serial), Serial::new(serial)))
    );
    (dir, manager, live)
}

/// The rows of the store that `manager` holds, read from the disk.
pub(super) fn manager_rows(manager: &ConfigManager) -> state::WitnessRows {
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .read_all()
        .unwrap()
}

/// A generation that makes a zone at an apex with no row writes the row of its serial and its
/// digest, and serves. The control: a generation that changes another file judges no zone, so a
/// row that the memory holds behind the zone that serves is not written again. The row is set
/// back in memory alone, where only a judgment would meet it.
#[test]
fn a_generation_writes_the_row_of_a_new_apex_and_judges_no_other_zone() {
    let (_dir, manager, live) = running(1);
    let lab = wire("lab.test");
    let stored = row(&manager_rows(&manager), "lab.test").cloned().unwrap();
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let behind = held.rows.get_mut(&lab).unwrap();
        behind.serial = Serial::new(0);
        behind.first = Serial::new(0);
    }
    generation(
        &manager,
        "note",
        Payload::CreateFile {
            path: std::path::PathBuf::from("notes/a.md"),
            content: String::from("a note\n"),
        },
        NOW + 10,
    );
    assert_eq!(
        row(&manager_rows(&manager), "lab.test"),
        Some(&stored),
        "an unchanged zone is not judged"
    );
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", 7, 9),
        NOW + 20,
    );
    assert_eq!(stop_in(&live, "new-test"), Some(None));
    let (serial, digest) = served(&live, "new-test");
    let rows = manager_rows(&manager);
    let new = row(&rows, "new.test").unwrap();
    assert_eq!(
        (
            serial,
            new.first,
            new.serial,
            new.digest,
            new.zone_id.as_deref()
        ),
        (
            7,
            Serial::new(7),
            Serial::new(7),
            Some(digest),
            Some("new-test")
        )
    );
}

/// A zone made again under another id at an apex that served 40 counts past it: its generation
/// moves its serial in its text to 41, and it serves 41 at once, with no frame in a journal. The
/// control: the zone at a new apex of the test above serves its own serial.
#[test]
fn a_zone_made_again_under_another_id_counts_past_its_old_row() {
    let (dir, manager, live) = running(40);
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
        NOW + 10,
    );
    assert_eq!(stop_in(&live, "lab-test"), None);
    generation(
        &manager,
        "again",
        zone_files("again-test", "lab.test", 1, 9),
        NOW + 20,
    );
    assert_eq!(stop_in(&live, "again-test"), Some(None));
    assert_eq!(served(&live, "again-test").0, 41);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(40), Serial::new(41)))
    );
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 30)),
        []
    );
    let root = dir.path().join("config/zones/again-test/records.zone");
    assert!(
        std::fs::read_to_string(root).unwrap().contains("(41 3600"),
        "the configuration root holds the moved serial"
    );
}

/// An edit that jumps the serial ahead of its row to 2^31 past the first serial is refused, and
/// names a serial to write inside the bound. The row first moves to 2^30, so the edit is ahead of
/// it. The control: one less, the last serial inside the bound, serves and takes its row.
#[test]
fn an_edit_past_the_bound_is_refused_with_a_serial_to_write() {
    let (_dir, manager, live) = running(1);
    generation(
        &manager,
        "half",
        replaced(records_at("lab.test", 1 << 30, 9)),
        NOW + 5,
    );
    let past = manager.submit(
        crate::command::tests::command("past", replaced(records_at("lab.test", (1 << 31) + 1, 8))),
        UnixSeconds::new(NOW + 10),
    );
    let refusal = past.unwrap_err().to_string();
    assert!(
        refusal.contains("2^31 from its first serial 1")
            && refusal.contains(&format!("such as {}", (1 << 30) + 1)),
        "{refusal}"
    );
    assert_eq!(served(&live, "lab-test").0, 1 << 30);
    generation(
        &manager,
        "inside",
        replaced(records_at("lab.test", 1 << 31, 8)),
        NOW + 20,
    );
    assert_eq!(served(&live, "lab-test").0, 1 << 31);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(1), Serial::new(1 << 31)))
    );
}

/// The revision that the pointer of `dir` names, as its file holds it.
fn pointer_of(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(
        state_root(dir)
            .join(crate::generation::DIRECTORY)
            .join("current"),
    )
    .unwrap()
}

/// Submit `payload` as command `name` at `now`, with the process crashing at `at`, and drop the
/// manager as a crash leaves it.
pub(in crate::command) fn crashed_at(
    manager: ConfigManager,
    at: crate::command::CrashBefore,
    name: &str,
    payload: Payload,
) {
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(NOW + 10),
        )
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came at {at:?}");
    drop(manager);
}

/// The row of a generation is on the disk before its pointer moves: a hook right before the rename
/// of the pointer reads the new row and the old pointer.
#[test]
fn the_row_of_a_generation_is_on_the_disk_before_its_pointer_moves() {
    let (dir, manager, _live) = running(1);
    let before = pointer_of(&dir);
    let state = state_root(&dir);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let hold = std::rc::Rc::clone(&seen);
    crate::generation::BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            let store = state::testing::witness(&state).unwrap();
            let serial = row(&store.read_all().unwrap(), "lab.test").map(|row| row.serial);
            let pointer =
                std::fs::read_to_string(state.join(crate::generation::DIRECTORY).join("current"))
                    .unwrap();
            *hold.borrow_mut() = Some((serial, pointer));
        }));
    });
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 5, 9)),
        NOW + 10,
    );
    crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    assert_eq!(
        seen.borrow().clone(),
        Some((Some(Serial::new(5)), before.clone()))
    );
    assert_ne!(pointer_of(&dir), before, "the pointer moved after the hook");
}

/// A write of the rows that fails before its commit refuses the generation: the command fails,
/// the pointer stays, the zone serves what it served and its row stays. The control: the same
/// change with no failure lands.
#[cfg(debug_assertions)]
#[test]
fn a_failed_write_of_the_rows_refuses_the_generation() {
    let (dir, manager, live) = running(1);
    let before = (pointer_of(&dir), manager_rows(&manager));
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_write();
    let refused = manager.submit(
        crate::command::tests::command("edit", replaced(records_at("lab.test", 5, 9))),
        UnixSeconds::new(NOW + 10),
    );
    assert!(refused.is_err(), "{refused:?}");
    let recorded = manager
        .control
        .get(&crate::command::tests::id("edit"))
        .unwrap()
        .unwrap();
    assert_eq!(recorded.state, tadoru_core::CommandState::Failed);
    assert_eq!((pointer_of(&dir), manager_rows(&manager)), before);
    assert_eq!(served(&live, "lab-test").0, 1);
    generation(
        &manager,
        "again",
        replaced(records_at("lab.test", 5, 9)),
        NOW + 20,
    );
    assert_eq!(served(&live, "lab-test").0, 5);
}

/// A write of the rows that fails after its commit leaves its rows on the disk, and the manager
/// reads them back, so the next judgment counts from them. The next change of the zone at the same
/// serial with other records then moves past the row that the failed write left, to 6, rather than
/// meet a store that refuses one serial with two contents. The control is the refusal itself: the
/// generation of the failed write did not land.
#[cfg(debug_assertions)]
#[test]
fn a_write_that_fails_after_its_commit_reads_its_rows_back() {
    let (_dir, manager, live) = running(1);
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_write_after_commit();
    let refused = manager.submit(
        crate::command::tests::command("edit", replaced(records_at("lab.test", 5, 9))),
        UnixSeconds::new(NOW + 10),
    );
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(
        served(&live, "lab-test").0,
        1,
        "the generation did not land"
    );
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(Serial::new(5)),
        "the rows of the failed write are on the disk"
    );
    generation(
        &manager,
        "other",
        replaced(records_at("lab.test", 5, 8)),
        NOW + 20,
    );
    assert_eq!(served(&live, "lab-test").0, 6);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(1), Serial::new(6)))
    );
}

/// A crash after the stage of a generation, before its rows or after them and before its flip,
/// ends with one move: the start finishes the staged generation, writes its row where the crash
/// came first, and serves the new serial, with no frame in the journal.
#[cfg(debug_assertions)]
#[test]
fn a_crash_after_the_stage_ends_with_one_move() {
    use crate::command::CrashBefore;
    for at in [CrashBefore::Rows, CrashBefore::Flip] {
        let (dir, manager, live) = running(1);
        drop(live);
        crashed_at(manager, at, "edit", replaced(records_at("lab.test", 5, 9)));
        let wrote = row(&rows_of(&dir), "lab.test").map(|row| row.serial.value());
        assert_eq!(
            wrote,
            Some(if at == CrashBefore::Rows { 1 } else { 5 }),
            "{at:?}"
        );
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{at:?}");
        let (serial, digest) = served(&live, "lab-test");
        drop(manager);
        let rows = rows_of(&dir);
        let now = row(&rows, "lab.test").unwrap();
        assert_eq!(
            (serial, now.first, now.serial, now.digest),
            (5, Serial::new(1), Serial::new(5), Some(digest)),
            "{at:?}"
        );
        assert_eq!(super::waits::lab_transactions(&dir), [], "{at:?}");
    }
}

/// A crash after the rows and before the flip, where the start cannot finish the staged
/// generation, leaves the zone of the old generation behind its row: the start holds it, and its
/// move serves one serial past the row. One extra serial, never one behind.
#[test]
fn a_crash_before_the_flip_that_the_start_cannot_finish_moves_once_more() {
    let (dir, manager, live) = running(1);
    drop(live);
    let revision = (manager.generations.current().unwrap().unwrap()).value() + 1;
    crashed_at(
        manager,
        crate::command::CrashBefore::Flip,
        "edit",
        replaced(records_at("lab.test", 5, 9)),
    );
    std::fs::remove_file(
        state_root(&dir)
            .join(crate::generation::DIRECTORY)
            .join(revision.to_string())
            .join("zones/lab-test/records.zone"),
    )
    .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(stop_in(&live, "lab-test").unwrap().is_some());
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 6);
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(1), Serial::new(6)))
    );
}

/// A zone keeps the row it has, with no judgment, only where the generation leaves its files as
/// they were and builds it with the serial and the digest that the live snapshot served. Every
/// other case is judged: other records at the same serial, as a zone that served from a head of its
/// journal and now serves at its files has, another serial, no zone served, and changed files. The
/// table is written by hand.
#[test]
fn a_zone_keeps_its_row_only_where_nothing_of_it_moved() {
    use super::super::generation::keeps_its_row;
    let zone = |serial: u32, host: u8| {
        zone::Zone::read(
            zone::ZoneId::new("lab-test").unwrap(),
            dns_proto::Name::from_text("lab.test").unwrap(),
            &records_at("lab.test", serial, host),
        )
        .unwrap()
    };
    let built = zone(4, 7);
    // (files unchanged, the zone that live served, keeps)
    let cases = [
        (true, Some(zone(4, 7)), true),
        (true, Some(zone(4, 8)), false),
        (true, Some(zone(5, 7)), false),
        (true, None, false),
        (false, Some(zone(4, 7)), false),
    ];
    for (unchanged, before, keeps) in cases {
        let served = before.as_ref().map(|before| before.soa().serial);
        assert_eq!(
            keeps_its_row(unchanged, before.as_ref(), &built),
            keeps,
            "{unchanged} {served:?} {:?}",
            before.as_ref().map(zone::Zone::digest)
        );
    }
}

/// A zone that live serves with other records at the serial that a generation builds it at, with
/// its files unchanged, is judged: it waits for a `SerialMove` and serves nothing unjudged, and the
/// edit of another file lands. That is not the case of a head of a journal that a generation serves
/// at its files: the live snapshot is set by hand, as a source of content that the files do not
/// name would set it. The control: the same generation with the live zone as its files read keeps
/// the row and serves.
#[test]
fn a_zone_with_other_records_at_the_same_serial_is_judged() {
    for other in [false, true] {
        let (_dir, manager, live) = running(4);
        if other {
            let lab = zone::Zone::read(
                super::waits::lab(),
                dns_proto::Name::from_text("lab.test").unwrap(),
                &records_at("lab.test", 4, 9),
            )
            .unwrap();
            let zones = live.snapshot().zones.with_zones(vec![lab]).unwrap();
            live.publish_zones(Arc::new(zones), |_| {});
            assert_eq!(served(&live, "lab-test").0, 4);
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let row = held.rows.get_mut(&wire("lab.test")).unwrap();
            row.digest = Some(served(&live, "lab-test").1);
        }
        generation(
            &manager,
            "note",
            Payload::CreateFile {
                path: std::path::PathBuf::from("notes/a.md"),
                content: String::from("a note\n"),
            },
            NOW + 10,
        );
        let stop = stop_in(&live, "lab-test").unwrap();
        match other {
            false => assert_eq!(stop, None),
            true => assert!(
                stop.as_deref()
                    .is_some_and(|reason| reason.starts_with("witness")),
                "{stop:?}"
            ),
        }
        assert!(
            manager.witness_wait_of(&super::waits::lab()).is_some() == other,
            "other records {other}"
        );
    }
}

/// A change that does not name the files of a zone refuses nothing for that zone: a candidate at
/// the bound, which the reconcile of a start meets beside an edit of another file, stops the zone,
/// and the change lands. The control: the same candidate in an edit of its own files is refused.
#[test]
fn a_change_that_does_not_name_a_zone_stops_it_at_the_bound() {
    let (dir, manager, live) = running(1);
    drop((manager, live));
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut half = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    half.serial = Serial::new(1 << 30);
    store.record(&[state::WitnessWrite::Import(half)]).unwrap();
    drop(store);
    offline(&dir, NOW + 5, |manager| {
        generation(
            manager,
            "far",
            replaced(records_at("lab.test", (1 << 31) + 1, 9)),
            NOW + 5,
        );
    });
    let mut landed = None;
    let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |manager| {
        landed = Some(manager.submit(
            crate::command::tests::command(
                "note",
                Payload::CreateFile {
                    path: std::path::PathBuf::from("notes/a.md"),
                    content: String::from("a note\n"),
                },
            ),
            UnixSeconds::new(NOW + 10),
        ));
    });
    replayed.unwrap();
    assert!(landed.unwrap().is_ok());
    let stop = stop_in(&live, "lab-test").unwrap();
    assert!(
        stop.as_deref()
            .is_some_and(|reason| reason.starts_with("witness-bound")),
        "{stop:?}"
    );
    let refused = manager.submit(
        crate::command::tests::command("edit", replaced(records_at("lab.test", (1 << 31) + 2, 9))),
        UnixSeconds::new(NOW + 20),
    );
    assert!(refused.is_err(), "{refused:?}");
}

/// A rollback is the way out of a bad revision, so a serial at the bound never refuses it: the
/// rollback lands and its zone stops with `witness-bound`. Its row lies at the last serial inside
/// the bound, so the serial that the rollback moves to passes it. The stop logs the line of a stop
/// at the bound, with its fields: the serial of the row, 2^31, since the zone put back at 1 lies
/// inside the bound and the move past the row has no room. The control: a row ten serials short of
/// the last, and the rollback serves past it with no such line.
#[test]
fn a_rollback_past_the_bound_lands_with_its_zone_stopped() {
    for (last, stops) in [(1u32 << 31, true), ((1u32 << 31) - 10, false)] {
        let (_dir, manager, live) = running(1);
        let before = manager.generations.current().unwrap().unwrap();
        generation(
            &manager,
            "last",
            replaced(records_at("lab.test", last, 9)),
            NOW + 10,
        );
        assert_eq!(served(&live, "lab-test").0, last);
        let (dispatch, logs) = crate::testing::capture();
        tracing::dispatcher::with_default(&dispatch, || {
            generation(&manager, "back", Payload::Rollback { to: before }, NOW + 20);
        });
        let lines = super::bound_lines(&logs());
        assert_eq!(lines.len(), usize::from(stops), "{lines:?}");
        let stop = stop_in(&live, "lab-test").unwrap();
        match stops {
            true => {
                assert!(
                    stop.as_deref()
                        .is_some_and(|reason| reason.starts_with("witness-bound")),
                    "{stop:?}"
                );
                super::holds_fields(
                    &lines[0],
                    &[
                        "zone=lab-test",
                        "apex=lab.test.",
                        "first=1",
                        "serial=2147483648",
                        "way_out=stop the server, and run `tadoru zone witness reset lab.test.`",
                    ],
                );
            }
            false => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, last + 1);
            }
        }
    }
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

/// A hand edit that changes a record and keeps the serial serves the next serial: the generation
/// moves it in its staged text, the configuration root holds the moved text, the row takes it,
/// and the record of the generation names the move with the digest of the edit. The control: the
/// same edit with the serial raised by hand serves as written, and records no move.
#[test]
fn a_hand_edit_that_keeps_the_serial_moves_it_in_its_text() {
    for raised in [false, true] {
        let (dir, manager, live) = running(1);
        let serial = if raised { 5 } else { 1 };
        let edit = records_at("lab.test", serial, 9);
        generation(&manager, "edit", replaced(edit.clone()), NOW + 10);
        let want = if raised { 5 } else { 2 };
        assert_eq!(served(&live, "lab-test").0, want, "raised {raised}");
        let root =
            std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone")).unwrap();
        assert_eq!(root, records_at("lab.test", want, 9), "raised {raised}");
        let (first, witness) = row(&manager_rows(&manager), "lab.test")
            .map(|row| (row.first, row.serial))
            .unwrap();
        assert_eq!(
            (first, witness),
            (Serial::new(1), Serial::new(want)),
            "raised {raised}"
        );
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        let moves: Vec<_> = record
            .moves
            .iter()
            .map(|moved| {
                (
                    moved.zone.as_str(),
                    moved.serial_before.value(),
                    moved.serial_after.value(),
                    moved.replaced,
                )
            })
            .collect();
        let digest = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(edit.as_bytes()));
        match raised {
            false => assert_eq!(moves, [("lab-test", 1, 2, digest)]),
            true => assert_eq!(moves, []),
        }
    }
}

/// A generation that turns on a zone whose apex served past its text moves the serial in a file
/// that the command did not name, and the row of the command says so once, after its checks: it
/// names the `records.zone` beside the `zone.toml`. The control: the command that turned the zone
/// off names its `zone.toml` alone.
#[test]
fn the_row_of_a_command_names_the_text_that_its_move_rewrote() {
    let (dir, manager, live) = running(1);
    let meta = |enabled: bool| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/lab-test/zone.toml"),
        content: format!("name = \"lab.test\"\nkind = \"primary\"\nenabled = {enabled}\n"),
    };
    generation(&manager, "off", meta(false), NOW + 10);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut ahead = held.rows.get(&wire("lab.test")).unwrap().clone();
        ahead.serial = Serial::new(5);
        held.store
            .record(&[state::WitnessWrite::Import(ahead.clone())])
            .unwrap();
        held.rows.insert(ahead.apex.clone(), ahead);
    }
    generation(&manager, "on", meta(true), NOW + 20);
    assert_eq!(served(&live, "lab-test").0, 6);
    let replaced_file = settings::changes::Change::Replaced;
    assert_eq!(
        changed_files(&manager, "off"),
        [(String::from("zones/lab-test/zone.toml"), replaced_file)]
    );
    assert_eq!(
        changed_files(&manager, "on"),
        [
            (String::from("zones/lab-test/records.zone"), replaced_file),
            (String::from("zones/lab-test/zone.toml"), replaced_file),
        ]
    );
    let root =
        std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone")).unwrap();
    assert!(root.contains("(6 3600"), "{root}");
}

/// The warning for a serial that stays comes where no witness judged the zone, as in a process with
/// no witness, and gives way to the line of the move where the witness judged it. The control is
/// the first half: the same edit, with no witness held.
#[test]
fn the_warning_of_a_serial_that_stays_gives_way_to_the_move() {
    let (dir, manager, _live) = running(1);
    drop(manager);
    let unwitnessed = crate::testing::logged(|| {
        offline(&dir, NOW + 10, |manager| {
            generation(
                manager,
                "edit-1",
                replaced(records_at("lab.test", 1, 9)),
                NOW + 10,
            );
        });
    });
    assert!(
        unwitnessed.contains("did not move forward"),
        "{unwitnessed}"
    );
    let (_dir, manager, _live) = running(1);
    let witnessed = crate::testing::logged(|| {
        generation(
            &manager,
            "edit-2",
            replaced(records_at("lab.test", 1, 9)),
            NOW + 30,
        );
    });
    assert!(!witnessed.contains("did not move forward"), "{witnessed}");
    assert!(
        witnessed.contains("moved the serial of a zone past the serial it served"),
        "{witnessed}"
    );
}

/// For a seeded sample of serials, the edges of the circle and each change of the count of
/// digits among them, a `records.zone` at serial `c` moved to `to` reads as the zone written at
/// `to` by hand: the same digest, so only the serial moved. Its control: the text at `c` gives
/// another digest.
#[test]
fn a_text_moved_to_a_serial_reads_as_the_text_written_at_it() {
    let root = std::path::Path::new("/nowhere");
    let id = zone::ZoneId::new("lab-test").unwrap();
    let meta = "name = \"lab.test\"\nkind = \"primary\"\n";
    let read = |serial: u32| {
        let text = records_at("lab.test", serial, 9);
        let parts = settings::zones::Parts {
            meta: Some(meta.into()),
            records: Some(text.into()),
            included: Default::default(),
        };
        settings::zones::document_quietly(root, &id, &parts).unwrap()
    };
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u32
    };
    let mut pairs: Vec<(u32, u32)> = vec![
        (0, 1),
        (9, 10),
        (99_999, 100_000),
        (999_999_999, 1_000_000_000),
        (u32::MAX, 0),
        ((1 << 31) - 2, (1 << 31) - 1),
        ((1 << 31) - 1, 1 << 31),
    ];
    pairs.extend((0..2_000).map(|_| (next(), next())));
    for (c, to) in pairs {
        let (zone, document) = read(c);
        let text =
            crate::command::zone_files::thaw::serial_moved(&zone, &document, Serial::new(to))
                .unwrap()
                .unwrap();
        let parts = settings::zones::Parts {
            meta: Some(meta.into()),
            records: Some(text.as_str().into()),
            included: Default::default(),
        };
        let moved = settings::zones::one_quietly(root, &id, &parts).unwrap();
        let (written, _) = read(to);
        assert_eq!(moved.soa().serial, to, "{c} -> {to}");
        assert_eq!(moved.digest(), written.digest(), "{c} -> {to}");
        if c != to {
            assert_ne!(zone.digest(), written.digest(), "{c} -> {to}");
        }
    }
}

/// A static zone whose journal holds nothing past its base, as after a freeze and its thaw, serves
/// its files, which hold every transaction of it: its hand edit with a kept serial moves the serial
/// in its text, serves it with no stopped window, and writes no frame (the maintainer's choice of
/// 2026-10-30). The control of a zone whose journal adds changes past its base is
/// `a_zone_that_serves_its_journal_waits_for_a_serial_move`.
#[cfg(debug_assertions)]
#[test]
fn a_zone_whose_journal_holds_nothing_past_its_base_moves_in_its_text() {
    let (dir, manager, live) = running(1);
    let id = super::waits::lab();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 10),
        )
        .unwrap();
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("lab.test", 2, 8),
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &id,
            crate::command::tests::id("thaw"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 20),
            crate::command::ThawSerial::AsWritten,
        )
        .unwrap();
    assert_eq!(served(&live, "lab-test").0, 2);
    let frames = super::waits::lab_transactions(&dir);
    assert!(!frames.is_empty(), "the zone has a journal");
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 2, 9)),
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 3);
    assert_eq!(super::waits::lab_transactions(&dir), frames, "no frame");
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 40)),
        []
    );
}

/// A hand edit of a zone that waits for the witness, which a wait for a restart keeps, gives no
/// warning to raise the serial by hand: the witness moves it. The control is the first half of
/// `the_warning_of_a_serial_that_stays_gives_way_to_the_move`, where no witness is held.
#[test]
fn a_waiting_zone_gets_no_warning_to_raise_its_serial() {
    let (_dir, manager, _live) = super::waits::waiting();
    {
        let mut held = manager.witness_lock();
        let wait = held
            .as_mut()
            .unwrap()
            .waits
            .get_mut(&super::waits::lab())
            .unwrap();
        wait.kind = super::super::gate::WaitKind::Failed;
    }
    let logged = crate::testing::logged(|| {
        super::waits::edit_lab(&manager, 1, 11, NOW + 120);
    });
    assert!(manager.witness_wait_of(&super::waits::lab()).is_some());
    assert!(!logged.contains("did not move forward"), "{logged}");
}

/// The files of `lab-test` with an `$INCLUDE` line that reads `hosts.zone`, at `serial`.
fn split_lab(serial: u32, host: u8) -> Vec<Payload> {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
        content,
    };
    vec![
        file(
            "records.zone",
            format!(
                "{}$INCLUDE hosts.zone\n",
                records_at("lab.test", serial, host)
            ),
        ),
        file("hosts.zone", String::from("host IN A 192.0.2.99\n")),
    ]
}

/// A hand edit whose `records.zone` an `$INCLUDE` line splits, with records changed and the
/// serial kept, is refused, and names the file and the serial to write: the text cannot take it in
/// place. The control: the same edit with that serial written by hand lands.
#[test]
fn a_hand_edit_that_cannot_take_its_serial_is_refused_with_the_serial_to_write() {
    let (dir, manager, live) = running(1);
    let gone = Payload::DeleteFile {
        path: std::path::PathBuf::from("zones/lab-test/records.zone"),
    };
    let mut made = vec![gone];
    made.extend(split_lab(5, 7));
    generation(&manager, "split", Payload::Batch(made), NOW + 5);
    assert_eq!(served(&live, "lab-test").0, 5);
    let edit = |serial: u32| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/lab-test/records.zone"),
        content: format!("{}$INCLUDE hosts.zone\n", records_at("lab.test", serial, 9)),
    };
    let refused = manager
        .submit(
            crate::command::tests::command("kept", edit(5)),
            UnixSeconds::new(NOW + 10),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("zones/lab-test/records.zone")
            && refused.contains("$INCLUDE")
            && refused.contains("Write serial 6 in its SOA record"),
        "{refused}"
    );
    assert_eq!(served(&live, "lab-test").0, 5);
    generation(&manager, "raised", edit(6), NOW + 20);
    assert_eq!(served(&live, "lab-test").0, 6);
    drop((manager, dir));
}

/// The first adoption of a configuration root meets the row of an apex that served past its text:
/// a restore is the way out of a bad revision, so a serial never refuses it, and its text, which
/// an `$INCLUDE` line splits, is written whole at the moved serial with a warning. The control: a
/// text that takes the serial in place keeps its layout, its comment included.
#[test]
fn an_adoption_writes_a_text_whole_where_it_cannot_take_its_serial() {
    for split in [true, false] {
        let (dir, manager) = crate::command::tests::manager();
        let zone = dir.path().join("config/zones/lab-test");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(
            zone.join("zone.toml"),
            "name = \"lab.test\"\nkind = \"primary\"\n",
        )
        .unwrap();
        let tail = match split {
            true => "$INCLUDE hosts.zone\n",
            false => "; kept by hand\n",
        };
        std::fs::write(
            zone.join("records.zone"),
            format!("{}{tail}", records_at("lab.test", 1, 7)),
        )
        .unwrap();
        std::fs::write(zone.join("hosts.zone"), "host IN A 192.0.2.99\n").unwrap();
        manager
            .witness()
            .open_witness(UnixSeconds::new(NOW))
            .unwrap();
        {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let ahead = WitnessRow {
                spent_at: None,
                apex: wire("lab.test"),
                first: Serial::new(10),
                serial: Serial::new(10),
                digest: Some([7; 32]),
                digest_version: zone::ContentDigest::VERSION,
                state: WitnessState::Served,
                zone_id: Some(String::from("lab-test")),
                served_at: UnixSeconds::new(NOW),
                max_expire: Some(604_800),
            };
            held.store
                .record(&[state::WitnessWrite::Serve(ahead.clone())])
                .unwrap();
            held.rows.insert(ahead.apex.clone(), ahead);
            held.seed_owed = false;
        }
        let logged = crate::testing::logged(|| {
            assert_eq!(
                manager.adopt(UnixSeconds::new(NOW)).unwrap(),
                Some(Revision::new(1)),
                "split {split}"
            );
        });
        let staged = String::from_utf8(
            manager.files_of(Revision::new(1)).unwrap()
                [std::path::Path::new("zones/lab-test/records.zone")]
            .0
            .clone(),
        )
        .unwrap();
        let adopted = manager.snapshot_of(Revision::new(1)).unwrap();
        let lab = adopted
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "lab-test")
            .unwrap();
        assert_eq!(lab.soa().serial, 11, "split {split}: {staged}");
        assert!(!staged.contains("$INCLUDE"), "split {split}: {staged}");
        assert_eq!(
            staged.contains("; kept by hand"),
            !split,
            "split {split}: {staged}"
        );
        assert_eq!(
            logged.contains("wrote its records.zone whole"),
            split,
            "split {split}: {logged}"
        );
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(Serial::new(11)),
            "split {split}"
        );
    }
}

/// A plain thaw whose thawed zone would serve behind the serial that its apex served is refused,
/// and the zone stays frozen: the refusal names `--serial-bump` with the serial that it writes, and
/// a serial to write by hand. The control: the same thaw with the row where the freeze
/// left it lands, and writes the row of the thawed serial.
#[test]
fn a_thaw_that_would_need_a_move_is_refused() {
    for raised in [true, false] {
        let (dir, manager, live) = running(1);
        let id = super::waits::lab();
        manager
            .zones()
            .freeze(
                &id,
                crate::command::tests::id("freeze"),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(NOW + 10),
            )
            .unwrap();
        std::fs::write(
            dir.path().join("config/zones/lab-test/records.zone"),
            records_at("lab.test", 3, 9),
        )
        .unwrap();
        if raised {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let mut ahead = held.rows.get(&wire("lab.test")).unwrap().clone();
            ahead.serial = Serial::new(5);
            held.store
                .record(&[state::WitnessWrite::Import(ahead.clone())])
                .unwrap();
            held.rows.insert(ahead.apex.clone(), ahead);
        }
        let thawed = manager.zones().thaw(
            &id,
            crate::command::tests::id("thaw"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 20),
            crate::command::ThawSerial::AsWritten,
        );
        match raised {
            true => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(
                    refusal.contains("such as 6")
                        && refusal.contains("tadoru zone thaw lab-test --serial-bump")
                        && !refusal.contains("restart"),
                    "{refusal}"
                );
                assert_eq!(served(&live, "lab-test").0, 1);
            }
            false => {
                thawed.unwrap();
                assert_eq!(served(&live, "lab-test").0, 3);
                assert_eq!(
                    row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
                    Some(Serial::new(3))
                );
            }
        }
    }
}

/// Lower the bound of a file and of the set that the moves of this thread meet, for `run`.
fn lowered<T>(bounds: (Option<u64>, Option<u64>), run: impl FnOnce() -> T) -> T {
    super::super::hooks::LOWERED.with(|lowered| lowered.set(bounds));
    let ran = run();
    super::super::hooks::LOWERED.with(|lowered| lowered.set((None, None)));
    ran
}

/// A move that would take the set past its bound refuses the edit with that bound and its way out,
/// and stops the zone of a rollback, which lands. A move that would take the file past its own
/// bound refuses the edit and says to make the file smaller. The controls: the same edit with the
/// bounds as they are lands, and moves.
#[test]
fn a_move_past_a_bound_refuses_an_edit_and_stops_a_rollback() {
    let (_dir, manager, live) = running(1);
    let edit = || replaced(records_at("lab.test", 1, 9));
    for (name, bounds, says) in [
        ("set", (None, Some(1)), "octets in total. Make it smaller"),
        (
            "file",
            (Some(10), None),
            "octets of a file. Make the file smaller",
        ),
    ] {
        let refused = lowered(bounds, || {
            manager.submit(
                crate::command::tests::command(name, edit()),
                UnixSeconds::new(NOW + 10),
            )
        });
        let refusal = refused.unwrap_err().to_string();
        assert!(
            refusal.contains(says) && refusal.contains("serial 2"),
            "{refusal}"
        );
        assert_eq!(served(&live, "lab-test").0, 1);
    }
    generation(&manager, "landed", edit(), NOW + 20);
    assert_eq!(served(&live, "lab-test").0, 2);

    let before = manager.generations.current().unwrap().unwrap();
    generation(
        &manager,
        "five",
        replaced(records_at("lab.test", 5, 8)),
        NOW + 30,
    );
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut ahead = held.rows.get(&wire("lab.test")).unwrap().clone();
        ahead.serial = Serial::new(10);
        held.store
            .record(&[state::WitnessWrite::Import(ahead.clone())])
            .unwrap();
        held.rows.insert(ahead.apex.clone(), ahead);
    }
    lowered((None, Some(1)), || {
        generation(&manager, "back", Payload::Rollback { to: before }, NOW + 40);
    });
    let stop = stop_in(&live, "lab-test").unwrap();
    assert!(
        stop.as_deref()
            .is_some_and(|reason| reason.contains("octets in total")),
        "{stop:?}"
    );
}

/// The bound of the set counts the set as each move leaves it, so a move that shrinks its text
/// leaves room for a later move that grows another. Zone `a-test`, written at serial 4294967290
/// behind its row of 5, moves to 6 and loses nine octets. Then `lab-test`, written at its row of 9
/// with other records, moves to 10 and gains one. With the bound of the set at the size of the set
/// that they leave, the edit lands. The control: one octet below it, the edit is refused.
#[test]
fn the_bound_of_the_set_credits_a_move_that_shrinks_its_text() {
    let (_dir, manager, live) = running(9);
    add_zone(&manager, "a", 5, NOW + 5);
    let a = std::path::Path::new("zones/a-test/records.zone");
    let edit = || {
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: a.to_path_buf(),
                content: records_at("a.test", 4_294_967_290, 7),
            },
            replaced(records_at("lab.test", 9, 8)),
        ])
    };
    // The size of a set of files, from the files of its generation.
    let size_of = |manager: &ConfigManager| {
        let revision = manager.generations.current().unwrap().unwrap();
        let directory = manager.generations.directory(revision);
        let size =
            move |path: &std::path::Path| std::fs::metadata(directory.join(path)).unwrap().len();
        let recorded = manager.recorded_generation(revision).unwrap().unwrap();
        let total: u64 = recorded
            .manifest
            .iter()
            .map(|entry| size(&entry.path))
            .sum();
        (total, size)
    };
    let (total, size) = size_of(&manager);
    let length = |text: String| u64::try_from(text.len()).unwrap();
    let after = total - size(a) - size(std::path::Path::new("zones/lab-test/records.zone"))
        + length(records_at("a.test", 6, 7))
        + length(records_at("lab.test", 10, 8));
    let refused = lowered((None, Some(after - 1)), || {
        manager.submit(
            crate::command::tests::command("short", edit()),
            UnixSeconds::new(NOW + 10),
        )
    });
    let refusal = refused.unwrap_err().to_string();
    assert!(refusal.contains("octets in total"), "{refusal}");
    assert_eq!(
        (served(&live, "a-test").0, served(&live, "lab-test").0),
        (5, 9)
    );
    lowered((None, Some(after)), || {
        generation(&manager, "exact", edit(), NOW + 20);
    });
    assert_eq!(
        (served(&live, "a-test").0, served(&live, "lab-test").0),
        (6, 10)
    );
    assert_eq!(size_of(&manager).0, after, "the set that the moves left");
}

/// A change that does not name the files of a zone writes no text of it: a zone whose text an
/// `$INCLUDE` line splits, behind its row, meets the reconcile of a start with an edit of another
/// file, and the edit lands while the zone waits for its move. The control is
/// `a_hand_edit_that_cannot_take_its_serial_is_refused_with_the_serial_to_write`, where the edit
/// names the zone.
#[test]
fn a_bystander_that_cannot_take_its_serial_waits() {
    let (dir, manager, live) = running(1);
    let gone = Payload::DeleteFile {
        path: std::path::PathBuf::from("zones/lab-test/records.zone"),
    };
    let mut made = vec![gone];
    made.extend(split_lab(5, 7));
    generation(&manager, "split", Payload::Batch(made), NOW + 5);
    drop((manager, live));
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut ahead = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    ahead.serial = Serial::new(9);
    store.record(&[state::WitnessWrite::Import(ahead)]).unwrap();
    drop(store);
    let mut landed = None;
    let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |manager| {
        landed = Some(manager.submit(
            crate::command::tests::command(
                "note",
                Payload::CreateFile {
                    path: std::path::PathBuf::from("notes/a.md"),
                    content: String::from("a note\n"),
                },
            ),
            UnixSeconds::new(NOW + 10),
        ));
    });
    replayed.unwrap();
    assert!(landed.unwrap().is_ok());
    let stop = stop_in(&live, "lab-test").unwrap();
    assert!(
        stop.as_deref()
            .is_some_and(|reason| reason.contains("its serial moves past the serial 9")),
        "{stop:?}"
    );
    assert!(manager.witness_wait_of(&super::waits::lab()).is_some());
}

/// A zone that the replay of a generation serves from its journal is no text to move: a dynamic
/// zone with a transaction, turned off while its apex served past it and turned on again, waits for
/// a `SerialMove`, serves nothing until then, and the move serves past the row. The control: turned
/// on with its row as it was, it serves at once.
#[test]
fn a_zone_that_serves_its_journal_waits_for_a_serial_move() {
    for raised in [true, false] {
        let (_dir, manager, live) = running(1);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 5))
            .unwrap();
        let meta = |enabled: bool| Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: crate::command::tests::ZONE_META.replacen(
                "kind = \"primary\"\n",
                &format!("kind = \"primary\"\nenabled = {enabled}\n"),
                1,
            ),
        };
        generation(&manager, "off", meta(false), NOW + 10);
        let served_serial = {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let mut ahead = held.rows.get(&wire("example.test")).unwrap().clone();
            if raised {
                ahead.serial = Serial::new(10);
                held.store
                    .record(&[state::WitnessWrite::Import(ahead.clone())])
                    .unwrap();
                held.rows.insert(ahead.apex.clone(), ahead.clone());
            }
            ahead.serial
        };
        generation(&manager, "on", meta(true), NOW + 20);
        let stop = stop_in(&live, "example-test").unwrap();
        match raised {
            true => {
                assert!(
                    stop.as_deref()
                        .is_some_and(|reason| reason.contains("past the serial 10")),
                    "{stop:?}"
                );
                manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 30));
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(served(&live, "example-test").0, served_serial.plus(1));
            }
            false => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "example-test").0, 2);
            }
        }
    }
}

/// Write `text` into the `records.zone` of `lab-test` in the configuration root of `dir`, as a
/// person saves a file there, and give the command that the watcher makes of it.
fn saved(dir: &tempfile::TempDir, text: &str) -> Payload {
    std::fs::write(dir.path().join("config/zones/lab-test/records.zone"), text).unwrap();
    replaced(text.to_owned())
}

/// The `records.zone` of `lab-test` in the configuration root of `dir`.
fn root_text(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone")).unwrap()
}

/// The files kept aside by a projection that wrote over an edit, under the state root of `dir`.
fn rescued(dir: &tempfile::TempDir) -> usize {
    std::fs::read_dir(dir.path().join("state").join("overwritten")).map_or(0, |read| read.count())
}

/// A crash after the flip of a moved edit and before its projection leaves the edit at its old
/// serial in the configuration root. The start writes the moved text over it, with no copy kept
/// aside, as the record of the generation binds it, and the reconcile of the start finds no edit:
/// no second revision and no second move. With no record of what this server wrote, the start
/// writes that one file all the same.
#[test]
fn the_start_finishes_the_projection_of_a_moved_text() {
    for record in [true, false] {
        let (dir, manager, live) = running(1);
        drop(live);
        let edit = saved(&dir, &records_at("lab.test", 1, 9));
        crashed_at(
            manager,
            crate::command::CrashBefore::Projection,
            "edit",
            edit,
        );
        assert_eq!(
            root_text(&dir),
            records_at("lab.test", 1, 9),
            "record {record}"
        );
        if !record {
            std::fs::remove_file(state_root(&dir).join(crate::projected::FILE)).unwrap();
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(
            root_text(&dir),
            records_at("lab.test", 2, 9),
            "record {record}"
        );
        assert_eq!(rescued(&dir), 0, "record {record}");
        let revision = manager.generations.current().unwrap();
        let manager = Arc::new(manager);
        let reconciled = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(NOW + 110))
            .unwrap();
        assert!(
            reconciled.applied.is_empty(),
            "record {record}: {reconciled:?}"
        );
        assert_eq!(manager.generations.current().unwrap(), revision);
        assert_eq!(served(&live, "lab-test").0, 2, "record {record}");
    }
}

/// A projection of a moved edit that fails leaves the edit at its old serial in the root. The
/// reconcile that runs once the command lets go of the lock reads it as the server's unfinished
/// write, which the record of the generation binds, and makes no revision of it. The control: an
/// edit that the gate did not move is an edit of its own, which a reconcile takes.
#[test]
fn a_reconcile_after_a_failed_projection_takes_the_moved_edit_as_the_servers() {
    let (dir, manager, live) = running(1);
    let edit = saved(&dir, &records_at("lab.test", 1, 9));
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    generation(&manager, "edit", edit, NOW + 10);
    assert_eq!(root_text(&dir), records_at("lab.test", 1, 9));
    let revision = manager.generations.current().unwrap();
    let manager = Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let reconciled = reconciler.reconcile(UnixSeconds::new(NOW + 20)).unwrap();
    assert!(reconciled.applied.is_empty(), "{reconciled:?}");
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(served(&live, "lab-test").0, 2);
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("lab.test", 7, 8),
    )
    .unwrap();
    let reconciled = reconciler.reconcile(UnixSeconds::new(NOW + 30)).unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{reconciled:?}");
    assert_eq!(served(&live, "lab-test").0, 7);
}

/// A moved edit whose projection failed keeps its binding through an unrelated generation whose
/// projection fails too: the record of the later generation carries the move, so the reconcile
/// after them takes the edit in the root as the server's, and makes no revision, no serial and no
/// frame of it. The control is
/// `a_reconcile_after_a_failed_projection_takes_the_moved_edit_as_the_servers`, with no generation
/// between.
#[cfg(debug_assertions)]
#[test]
fn an_unrelated_generation_keeps_the_binding_of_a_moved_edit() {
    let (dir, manager, live) = running(1);
    let edit = saved(&dir, &records_at("lab.test", 1, 9));
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    generation(&manager, "edit", edit, NOW + 10);
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    generation(
        &manager,
        "note",
        Payload::CreateFile {
            path: std::path::PathBuf::from("notes/a.md"),
            content: String::from("a note\n"),
        },
        NOW + 20,
    );
    assert_eq!(root_text(&dir), records_at("lab.test", 1, 9));
    let revision = manager.generations.current().unwrap();
    let carried = manager
        .recorded_generation(revision.unwrap())
        .unwrap()
        .unwrap()
        .moves;
    assert_eq!(carried.len(), 1, "{carried:?}");
    let manager = Arc::new(manager);
    let reconciled = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(NOW + 30))
        .unwrap();
    assert!(reconciled.applied.is_empty(), "{reconciled:?}");
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(served(&live, "lab-test").0, 2);
    assert_eq!(super::waits::lab_transactions(&dir), []);
}

/// A zone moved twice in a row, with both projections failing, keeps the binding of the first edit:
/// the edit in the root at its old serial is still the server's, so the reconcile after them makes
/// no revision, no serial and no frame of it. The record of the second generation binds the first
/// edit beside its own. The control is `an_unrelated_generation_keeps_the_binding_of_a_moved_edit`,
/// where the second generation does not move the zone.
#[cfg(debug_assertions)]
#[test]
fn a_zone_moved_again_keeps_the_binding_of_its_first_edit() {
    let (dir, manager, live) = running(1);
    let edit = saved(&dir, &records_at("lab.test", 1, 9));
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    generation(&manager, "edit", edit, NOW + 10);
    assert_eq!(served(&live, "lab-test").0, 2);
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    generation(
        &manager,
        "again",
        replaced(records_at("lab.test", 2, 8)),
        NOW + 20,
    );
    assert_eq!(served(&live, "lab-test").0, 3);
    assert_eq!(root_text(&dir), records_at("lab.test", 1, 9));
    let revision = manager.generations.current().unwrap();
    let carried: Vec<(u32, u32)> = manager
        .recorded_generation(revision.unwrap())
        .unwrap()
        .unwrap()
        .moves
        .iter()
        .map(|moved| (moved.serial_before.value(), moved.serial_after.value()))
        .collect();
    assert_eq!(carried, [(2, 3), (1, 2)]);
    let manager = Arc::new(manager);
    let reconciled = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(NOW + 30))
        .unwrap();
    assert!(reconciled.applied.is_empty(), "{reconciled:?}");
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(served(&live, "lab-test").0, 3);
    assert_eq!(super::waits::lab_transactions(&dir), []);
}

/// Write a journal of zone `id` under the state root of `dir` that ends in a freeze at `serial`,
/// as a zone deleted while frozen leaves it, with its row of the ledger in place.
pub(super) fn kept_frozen_journal(dir: &tempfile::TempDir, id: &str, serial: u32) {
    let zones = state_root(dir).join(crate::ZONES_DIR).join(id);
    std::fs::create_dir_all(&zones).unwrap();
    let mut bytes = Vec::new();
    zone::journal::Header {
        zone: zone::ZoneId::new(id).unwrap(),
        id: zone::journal::JournalId::new([4; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    }
    .write(&mut bytes);
    zone::journal::Transaction::freeze(1, Serial::new(serial), 900, [2; 16])
        .write(&mut bytes)
        .unwrap();
    std::fs::write(zones.join(zone_store::journal::FILE), bytes).unwrap();
    // The ledger records the journal in place, as the writer of a first journal leaves it: a
    // journal that the ledger does not hold is a doubt of the freeze state of its zone.
    let control = ControlStore::open(&state_root(dir)).unwrap();
    control
        .record_journal([4; 16], id, 0, [0; 32], Revision::new(1))
        .unwrap();
    control.record_in_place([4; 16]).unwrap();
}

/// Put the row of `apex` at first and last serial `serial` into the witness that `manager` holds.
pub(super) fn seat_row(manager: &ConfigManager, apex: &str, serial: u32) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let row = WitnessRow {
        spent_at: None,
        apex: wire(apex),
        first: Serial::new(serial),
        serial: Serial::new(serial),
        digest: Some([7; 32]),
        digest_version: zone::ContentDigest::VERSION,
        state: WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(NOW),
        max_expire: Some(604_800),
    };
    held.store
        .record(&[state::WitnessWrite::Serve(row.clone())])
        .unwrap();
    held.rows.insert(row.apex.clone(), row);
}

/// An import of a zone over a kept journal that ends in a freeze at H, where its apex served H +
/// 2^31 - 1, is refused: no thaw from H could move past that row in one step. The refusal names
/// another id and the thaw with the server stopped, and no cut or remake, which do not drop a
/// standing freeze. The controls: at H + 2^31 - 2 the zone comes in frozen and waits for
/// `--serial-bump`, and with no row it comes in frozen and serves.
#[test]
fn an_import_over_a_kept_frozen_journal_checks_the_bound_from_its_head() {
    const H: u32 = 5;
    for (ahead, lands) in [
        (Some(2_147_483_647), false),
        (Some(2_147_483_646), true),
        (None, true),
    ] {
        let (dir, manager, live) = running(1);
        kept_frozen_journal(&dir, "new-test", H);
        if let Some(ahead) = ahead {
            seat_row(&manager, "new.test", H + ahead);
        }
        let made = manager.submit(
            crate::command::tests::command("import", zone_files("new-test", "new.test", H, 9)),
            UnixSeconds::new(NOW + 10),
        );
        match lands {
            false => {
                let refusal = made.unwrap_err().to_string();
                assert!(
                    refusal.contains("frozen at serial 5")
                        && refusal.contains("under another id")
                        && refusal.contains("tadoru zone thaw new-test --serial-bump")
                        && !refusal.contains("journal cut"),
                    "{refusal}"
                );
                assert_eq!(stop_in(&live, "new-test"), None);
            }
            true => {
                made.unwrap();
                let stop = stop_in(&live, "new-test").unwrap();
                match ahead {
                    Some(_) => assert!(
                        stop.as_deref()
                            .is_some_and(|reason| reason.contains("--serial-bump")),
                        "{stop:?}"
                    ),
                    None => assert_eq!(stop, None),
                }
                let frozen = live
                    .load()
                    .zones
                    .iter()
                    .find(|zone| zone.id().as_str() == "new-test")
                    .and_then(|zone| zone.frozen());
                // A stopped zone is published thawed, so the zone that serves shows the freeze.
                let shown = ahead.is_none().then_some(H);
                assert_eq!(
                    frozen.map(|freeze| freeze.serial),
                    shown.map(Serial::new),
                    "{ahead:?}"
                );
            }
        }
    }
}

/// A zone that served frozen at its apex is no zone that a generation makes, so its bound from
/// H is not checked again: a change of another file lands, though its row lies past it, as only a
/// write outside the table of transitions leaves it.
#[test]
fn a_zone_served_frozen_before_is_not_checked_again() {
    let (_dir, manager, live) = running(1);
    let id = super::waits::lab();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 10),
        )
        .unwrap();
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut ahead = held.rows.get(&wire("lab.test")).unwrap().clone();
        ahead.serial = Serial::new(1 << 31);
        held.store
            .record(&[state::WitnessWrite::Import(ahead.clone())])
            .unwrap();
        held.rows.insert(ahead.apex.clone(), ahead);
    }
    generation(
        &manager,
        "note",
        Payload::CreateFile {
            path: std::path::PathBuf::from("notes/a.md"),
            content: String::from("a note\n"),
        },
        NOW + 20,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
}

/// A row behind the frozen head H needs nothing of a thaw, since any serial ahead of H is ahead of
/// it: an import over a kept journal frozen at 100, where the apex served 3, lands frozen and takes
/// its row. The control: a row 2^31 - 1 past H is refused, in
/// `an_import_over_a_kept_frozen_journal_checks_the_bound_from_its_head`.
#[test]
fn a_row_behind_the_frozen_head_passes_the_bound_from_it() {
    let (dir, manager, live) = running(1);
    kept_frozen_journal(&dir, "new-test", 100);
    seat_row(&manager, "new.test", 3);
    generation(
        &manager,
        "import",
        zone_files("new-test", "new.test", 100, 9),
        NOW + 10,
    );
    let frozen = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "new-test")
        .and_then(|zone| zone.frozen());
    assert_eq!(frozen.map(|freeze| freeze.serial), Some(Serial::new(100)));
    assert_eq!(
        row(&manager_rows(&manager), "new.test").map(|row| row.serial),
        Some(Serial::new(100))
    );
}

/// A rollback that brings back a zone over a kept journal frozen at H, where the apex served H +
/// 2^31 - 1, is the way out of a bad revision: it lands, and the zone stops with the way out of the
/// bound from H. A stopped zone is not frozen, so the projection writes its files into the
/// configuration root, and the journal keeps its freeze. Break: a stopped zone kept among the
/// freezes of the applier, which leaves its files out of the root.
#[test]
fn a_rollback_over_a_kept_frozen_journal_past_the_bound_stops_the_zone() {
    const H: u32 = 5;
    let (dir, manager, live) = running(1);
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", H, 9),
        NOW + 10,
    );
    let made = manager.generations.current().unwrap().unwrap();
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/new-test/{name}")),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
        NOW + 20,
    );
    kept_frozen_journal(&dir, "new-test", H);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut far = held.rows.get(&wire("new.test")).unwrap().clone();
        far.serial = Serial::new(H + 2_147_483_647);
        held.store
            .record(&[state::WitnessWrite::Serve(far.clone())])
            .unwrap();
        held.rows.insert(far.apex.clone(), far);
    }
    let journal = state_root(&dir)
        .join("zones/new-test")
        .join(zone_store::journal::FILE);
    let bytes = std::fs::read(&journal).unwrap();
    generation(&manager, "back", Payload::Rollback { to: made }, NOW + 30);
    let stop = stop_in(&live, "new-test").unwrap();
    assert!(
        stop.as_deref()
            .is_some_and(|reason| reason.contains("frozen at serial 5")),
        "{stop:?}"
    );
    let id = zone::ZoneId::new("new-test").unwrap();
    assert!(!manager.frozen.lock().unwrap().contains_key(&id));
    let running = manager.generations.current().unwrap().unwrap();
    for name in ["zone.toml", "records.zone"] {
        let path = std::path::Path::new("zones/new-test").join(name);
        assert_eq!(
            std::fs::read(dir.path().join("config").join(&path)).ok(),
            std::fs::read(manager.generations.directory(running).join(&path)).ok(),
            "{name}"
        );
    }
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
}
