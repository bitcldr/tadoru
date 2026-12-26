//! A command with the server stopped against the serial witness, which it reads and does not write.
//!
//! The first dynamic update of `example.test` comes after the last revision here, so no revision
//! marks its journal, and a rollback lists the zone as unmarked. The start cannot move the serial of
//! such a zone.

use super::generation::{records_at, replaced, running};
use super::statement_steps::make;
use super::*;
use crate::command::tests::ZONE_META;
use crate::command::witness::FreezeDoubt;
use crate::command::{MovedSerial, Stated};
use state::{SerialWitness, WitnessLook};
use tadoru_core::Revision;

/// The start that ends each test.
const LATER: i64 = NOW + 100;

/// The file `name` of zone `id`.
fn file(id: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{id}/{name}"))
}

/// `example.test` at serial `serial` in the revision that this gives, then a revision that changes
/// its `zone.toml` alone, then `updates` updates, each of which moves the serial by one.
fn unbound(serial: u32, updates: u8) -> (tempfile::TempDir, u64) {
    unbound_from(ZONE_META.to_owned(), serial, updates)
}

/// [`unbound`], where the revision that this gives holds the `zone.toml` `meta`. The one after it
/// turns the zone on.
fn unbound_from(meta: String, serial: u32, updates: u8) -> (tempfile::TempDir, u64) {
    let (dir, manager) = crate::command::tests::manager();
    let made = |name, content| Payload::CreateFile {
        path: file("example-test", name),
        content,
    };
    let records = ZONE_RECORDS.replace("( 1 3600", &format!("( {serial} 3600"));
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![made("zone.toml", meta), made("records.zone", records)]),
        100,
    );
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    let first = current(&manager);
    generation(&manager, "meta", turned_on(), NOW + 1);
    for last in 0..updates {
        manager
            .zones()
            .submit_update(
                command(&format!("update-{last}"), add(&format!("a{last}"), last)),
                UnixSeconds::new(NOW + 2),
            )
            .unwrap();
    }
    (dir, first)
}

/// A `zone.toml` of `example.test` that says `enabled = true`.
fn turned_on() -> Payload {
    Payload::Set {
        path: file("example-test", "zone.toml"),
        setting: "enabled".into(),
        value: "true".into(),
    }
}

/// The running revision of `manager`.
fn current(manager: &ConfigManager) -> u64 {
    manager.generations.current().unwrap().unwrap().value()
}

/// The `records.zone` of zone `id` in the running revision of `dir`.
fn text(dir: &tempfile::TempDir, id: &str) -> String {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let files = manager.files_of(Revision::new(current(&manager))).unwrap();
    String::from_utf8(files[&file(id, "records.zone")].0.clone()).unwrap()
}

/// What a read of the witness of `dir` gives, or what stands there.
fn looked(dir: &tempfile::TempDir) -> String {
    match SerialWitness::look(&state_root(dir)).unwrap() {
        WitnessLook::Store { file, rows } => format!("{file:?} {rows:?}"),
        WitnessLook::Absent => String::from("absent"),
        WitnessLook::Orphans => String::from("orphans"),
        WitnessLook::Older { version } => format!("version {version}"),
        WitnessLook::Damaged { problem } => format!("damaged: {problem}"),
    }
}

/// Run the statements `sql` on the state file of `dir` by hand.
fn by_hand_in(dir: &tempfile::TempDir, sql: &str) {
    rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// Submit `payload` with the server stopped. The witness must read the same after it, whatever
/// the command did.
fn submitted(
    dir: &tempfile::TempDir,
    name: &str,
    payload: Payload,
) -> Result<Vec<MovedSerial>, CommandError> {
    let before = looked(dir);
    let mut said = None;
    offline(dir, NOW + 50, |manager| {
        assert!(!manager.holds_witness());
        said = Some(manager.submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(NOW + 50),
        ));
    });
    assert_eq!(looked(dir), before, "{name} changed the witness");
    said.unwrap().map(|applied| applied.moved_serials)
}

/// The rollback of `dir` to revision `to` with the server stopped.
fn back(dir: &tempfile::TempDir, to: u64) -> Result<Vec<MovedSerial>, CommandError> {
    let to = Revision::new(to);
    submitted(dir, "back", Payload::Rollback { to })
}

/// The serial that zone `id` serves after a start at `now` and the moves that it owes, or the reason
/// that stops it.
fn after_start(dir: &tempfile::TempDir, id: &str, now: i64) -> Result<u32, String> {
    let (manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    manager.witness().run_serial_moves(UnixSeconds::new(now));
    match stop_in(&live, id).expect("the zone is there") {
        None => Ok(served(&live, id).0),
        Some(reason) => Err(reason),
    }
}

/// Set the row of `example.test` by hand to the first serial `first` and the last serial `serial`,
/// with the records of nobody.
fn set_row(dir: &tempfile::TempDir, first: u32, serial: u32, state: WitnessState) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let stands = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    store
        .write_row_as_is(&WitnessRow {
            first: Serial::new(first),
            serial: Serial::new(serial),
            digest: Some([7; 32]),
            state,
            ..stands
        })
        .unwrap();
}

/// The rollback puts `example.test` past the row of its apex, and each of two starts serves it
/// there. Break: the gate judges no zone, which stops the zone at both starts.
#[test]
fn a_rollback_moves_an_unmarked_zone_past_its_row() {
    for updates in [1u8, 3] {
        let (dir, first) = unbound(1, updates);
        let last = 1 + u32::from(updates);
        assert_eq!(
            row(&rows_of(&dir), "example.test").map(|row| row.serial),
            Some(Serial::new(last))
        );
        let moved = MovedSerial {
            zone: zone::ZoneId::new("example-test").unwrap(),
            from: Serial::new(1),
            to: Serial::new(last + 1),
        };
        assert_eq!(back(&dir, first).unwrap(), [moved]);
        for now in [LATER, LATER + 100] {
            assert_eq!(
                after_start(&dir, "example-test", now),
                Ok(last + 1),
                "{now}"
            );
        }
    }
}

/// Where the rollback counts past the files of the running revision and the gate then moves the serial
/// past the row, the answer of the command holds one move, from the serial put back to the last one.
#[test]
fn two_moves_of_one_zone_are_one_in_the_answer() {
    let (dir, to) = unbound(1, 1);
    back(&dir, to).unwrap();
    set_row(&dir, 1, 9, WitnessState::Served);
    let again = Payload::Rollback {
        to: Revision::new(to),
    };
    let moved = submitted(&dir, "again", again).unwrap();
    let serials: Vec<_> = moved.iter().map(|moved| (moved.from, moved.to)).collect();
    assert_eq!(serials, [(Serial::new(1), Serial::new(10))]);
    assert!(text(&dir, "example-test").contains("( 10 3600"));
}

/// An update of a listed zone that serves is refused with the two commands, and the words ask for a
/// stop of the server only for the remake and for a stopped zone. Break: the words that ask for it
/// in every case.
#[test]
fn an_update_of_a_listed_zone_that_serves_names_no_stop_for_the_checkpoint() {
    let (dir, to) = unbound(1, 1);
    back(&dir, to).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, LATER, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let refused = manager
        .zones()
        .submit_update(command("late", add("late", 9)), UnixSeconds::new(LATER))
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains(
            "`tadoru zone checkpoint example-test` keeps the files and the journal. `tadoru zone \
             journal remake example-test` keeps the files and drops the journal. Both leave its \
             updates out. Stop the server for the remake, or for a stopped zone"
        ),
        "{refused}"
    );
}

/// The row decides by the arithmetic of RFC 1982, and the serial that the rollback writes is the one
/// that the start serves.
#[test]
fn the_row_counts_by_the_arithmetic_of_serials() {
    // The serial of the files, the row, and the serial that serves.
    for (files, first, last, serves) in [
        // The row is ahead, and so is one with the serial of the files and other records.
        (1, 1, 9, 10),
        (1, 1, 1, 2),
        // The files are ahead of a row before the wrap, although the number is lower.
        (1, u32::MAX - 5, u32::MAX, 1),
        // The next serial wraps.
        (u32::MAX - 2, u32::MAX - 5, u32::MAX, 0),
        // The files and the row do not compare, so the row alone decides.
        (1, 1 << 30, (1 << 31) + 1, (1 << 31) + 2),
    ] {
        let case = format!("files {files}, row {first} to {last}");
        let (dir, to) = unbound(files, 1);
        set_row(&dir, first, last, WitnessState::Served);
        back(&dir, to).unwrap();
        assert!(
            text(&dir, "example-test").contains(&format!("( {serves} 3600")),
            "{case}: {}",
            text(&dir, "example-test")
        );
        assert_eq!(
            after_start(&dir, "example-test", LATER),
            Ok(serves),
            "{case}"
        );
    }
}

/// A row that leaves no serial, and one that waits for its command, do not refuse the rollback. The
/// next start stops the zone with the way out of the witness.
#[test]
fn a_row_that_stops_its_zone_does_not_refuse_the_rollback() {
    for (last, state, reason) in [
        // The last serial inside the bound of 2^31 from the first.
        (1 << 31, WitnessState::Served, "witness-bound: "),
        (9, WitnessState::Fenced, "witness-fenced: "),
    ] {
        let (dir, to) = unbound(1, 1);
        set_row(&dir, 1, last, state);
        back(&dir, to).unwrap();
        let stop = after_start(&dir, "example-test", LATER).unwrap_err();
        assert!(stop.starts_with(reason), "{stop}");
    }
}

/// With no row to count from, the rollback keeps the serial of the old revision: a history that is
/// lost, and a part that is gone.
#[test]
fn a_rollback_with_no_row_counts_from_the_files() {
    for (name, sql) in [
        ("no row", "DELETE FROM witness"),
        (
            "lost history",
            "DELETE FROM witness; UPDATE store SET history_lost = 1791374401",
        ),
    ] {
        let (dir, to) = unbound(1, 1);
        by_hand_in(&dir, sql);
        back(&dir, to).unwrap();
        assert!(text(&dir, "example-test").contains("( 1 3600"), "{name}");
    }
    let (dir, to) = unbound(1, 1);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    back(&dir, to).unwrap();
    assert!(text(&dir, "example-test").contains("( 1 3600"));
}

/// A witness that does not read refuses a rollback that lists a zone as unmarked, and nothing
/// changes. The start that the refusal names repairs it, and the same rollback then lands. The
/// control: the same witness does not refuse a rollback that lists no zone. Break: the rollback lands
/// and says nothing, and the next start stops the zone.
#[test]
fn a_witness_that_does_not_read_refuses_a_rollback_that_lists_a_zone() {
    let damaged = "DELETE FROM store";
    let older = "UPDATE schema_parts SET version = version - 1 WHERE part = 'serials'";
    let newer = "UPDATE schema_parts SET version = version + 1 WHERE part = 'serials'";
    for (sql, way_out) in [
        (
            damaged,
            "Start the server once, which makes the serial witness again with a lost history, \
             also where it then ends at the running revision. Stop the server. Where the running \
             revision reads, give the zone its row, then run this again: `tadoru zone witness \
             accept`, or `tadoru zone witness raise example.test. <serial>` where a secondary can \
             hold a serial ahead of the one that the zone serves. Where that revision does not \
             read, run this again first, then `tadoru zone witness raise example.test. <serial>` \
             and `tadoru zone checkpoint example-test`, and start the server. As <serial>, give \
             the highest one that a secondary holds",
        ),
        (
            older,
            "Start the server once, which makes the serial witness ready also where it then ends \
             at the running revision. Stop the server, and run this again",
        ),
        (newer, "Run this again with the build that wrote it"),
    ] {
        let (dir, to) = unbound(1, 1);
        by_hand_in(&dir, sql);
        let refused = match sql == newer {
            true => {
                let mut said = None;
                offline(&dir, NOW + 50, |manager| {
                    let to = Revision::new(to);
                    said = Some(manager.submit(
                        crate::command::tests::command("back", Payload::Rollback { to }),
                        UnixSeconds::new(NOW + 50),
                    ));
                });
                said.unwrap().map(|applied| applied.moved_serials)
            }
            false => back(&dir, to),
        };
        let refused = refused.unwrap_err().to_string();
        for part in [
            "the serial witness does not read (",
            "example-test",
            way_out,
        ] {
            assert!(refused.contains(part), "{sql}: {part} in {refused}");
        }
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        assert_eq!(current(&manager), to + 1, "{sql}");
    }

    for sql in [damaged, older] {
        let (dir, manager, _live) = running(40);
        let to = current(&manager);
        generation(
            &manager,
            "edit",
            replaced(records_at("lab.test", 41, 8)),
            NOW + 10,
        );
        drop(manager);
        by_hand_in(&dir, sql);
        back(&dir, to).unwrap();
        assert!(text(&dir, "lab-test").contains("(42 3600"), "{sql}");
    }
}

/// A zone that the parent listed at the same files was judged by the command that listed it, so a
/// later command that leaves it alone does not need the witness. Break: the gate asks for each zone
/// that the revision lists.
#[test]
fn a_witness_that_does_not_read_refuses_no_command_that_leaves_the_listed_zone_alone() {
    let (dir, to) = unbound(1, 1);
    back(&dir, to).unwrap();
    by_hand_in(&dir, "DELETE FROM store");
    let other = Payload::Batch(vec![
        Payload::CreateFile {
            path: file("lab-test", "zone.toml"),
            content: String::from("name = \"lab.test\"\nkind = \"primary\"\n"),
        },
        Payload::CreateFile {
            path: file("lab-test", "records.zone"),
            content: records_at("lab.test", 1, 8),
        },
    ]);
    submitted(&dir, "other", other).unwrap();
    let comment = Payload::ReplaceFile {
        path: file("example-test", "zone.toml"),
        content: format!("# A comment.\n{ZONE_META}"),
    };
    submitted(&dir, "comment", comment).unwrap();
}

/// The steps that the refusal over a damaged witness names, each up to a start that serves past the
/// serial of the row: `accept` or a raise before the rollback, and a raise with a checkpoint after
/// it, for a running revision that does not read. With no row, the start stops the zone for the lost
/// history.
#[test]
fn a_rollback_lands_after_the_steps_that_its_refusal_names() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Row {
        Accept,
        Raise,
        RaiseAfter,
        None,
    }
    let raise = |dir: &tempfile::TempDir| {
        let manager = ConfigManager::open(&roots_of(dir)).unwrap();
        manager
            .witness()
            .raise_witness(
                "example.test",
                Serial::new(9),
                None,
                None,
                "uid:1000",
                UnixSeconds::new(LATER + 10),
            )
            .unwrap();
    };
    for (row, serves) in [
        (Row::Accept, Some(3)),
        (Row::Raise, Some(10)),
        (Row::RaiseAfter, Some(10)),
        (Row::None, None),
    ] {
        let (dir, to) = unbound(1, 1);
        by_hand_in(&dir, "DELETE FROM store");
        back(&dir, to).unwrap_err();
        let (manager, _live, _witness, replayed) = started(&dir, LATER, |_| {});
        replayed.unwrap();
        drop(manager);
        match row {
            Row::Accept => {
                let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
                manager
                    .witness()
                    .accept_witness(None, "uid:1000", UnixSeconds::new(LATER + 10))
                    .unwrap();
            }
            Row::Raise => raise(&dir),
            Row::RaiseAfter | Row::None => {}
        }
        let again = Payload::Rollback {
            to: Revision::new(to),
        };
        let moved = submitted(&dir, "again", again).unwrap();
        let before = matches!(row, Row::Accept | Row::Raise);
        assert_eq!(moved.len(), usize::from(before), "{row:?}");
        if row == Row::RaiseAfter {
            raise(&dir);
            super::freeze::checkpointed(&ConfigManager::open(&roots_of(&dir)).unwrap());
        }
        for now in [LATER + 100, LATER + 200] {
            let after = after_start(&dir, "example-test", now);
            match serves {
                Some(serial) => assert_eq!(after, Ok(serial), "{row:?} at {now}"),
                None => {
                    let stop = after.unwrap_err();
                    assert!(stop.starts_with("witness-history-lost"), "{stop}");
                }
            }
        }
    }
}

/// A zone that is off at the rollback is judged by the command that turns it on, so it serves past
/// its row at each of two starts, and a witness that does not read refuses that command. Break: the
/// gate takes a zone that the parent lists at the same files as judged, which stops the zone at both
/// starts.
#[test]
fn a_listed_zone_is_judged_when_a_command_turns_it_on() {
    let off = || unbound_from(format!("enabled = false\n{ZONE_META}"), 1, 3);
    let (dir, to) = off();
    assert_eq!(back(&dir, to).unwrap(), []);
    let moved = submitted(&dir, "on", turned_on()).unwrap();
    assert_eq!(moved[0].to, Serial::new(5));
    for now in [LATER, LATER + 100] {
        assert_eq!(after_start(&dir, "example-test", now), Ok(5), "{now}");
    }

    let (dir, to) = off();
    back(&dir, to).unwrap();
    by_hand_in(&dir, "DELETE FROM store");
    let refused = submitted(&dir, "on", turned_on()).unwrap_err().to_string();
    assert!(refused.contains("the serial witness does not read ("));
}

/// A listed zone whose freeze state is in doubt moves past its row too, so one statement and one
/// start serve it. Its journal has no anchor, so no freeze can be stated there and the move takes no
/// choice from a person. Break: the gate leaves the zone out, which stops it after the statement.
#[test]
fn a_rollback_moves_a_zone_whose_freeze_state_is_in_doubt() {
    for gone in [false, true] {
        let (dir, to) = unbound(1, 3);
        match gone {
            true => std::fs::remove_file(super::freeze::example_journal(&dir)).unwrap(),
            false => super::freeze::cut_after_damage(&dir),
        }
        assert_eq!(back(&dir, to).unwrap().len(), 1, "gone {gone}");
        let (manager, _live, _witness, replayed) = started(&dir, LATER, |_| {});
        replayed.unwrap();
        let doubt = manager.freeze_doubt_of(&super::waits::example());
        match gone {
            true => assert!(matches!(doubt, Some(FreezeDoubt::Gone)), "{doubt:?}"),
            false => assert!(
                matches!(doubt, Some(FreezeDoubt::Replaced { .. })),
                "{doubt:?}"
            ),
        }
        drop(manager);
        assert!(make(&dir, Stated::FrozenAt(Serial::new(4)), "frozen").is_err());
        make(&dir, Stated::NotFrozen, "settle").unwrap();
        for now in [LATER + 100, LATER + 200] {
            assert_eq!(
                after_start(&dir, "example-test", now),
                Ok(5),
                "gone {gone} at {now}"
            );
        }
    }
}

/// A static zone waits for the start, which moves it past the row of its apex: after a delete, and
/// where the zone serves another apex now. The serials of the other apex do not count.
#[test]
fn a_rollback_leaves_a_static_zone_to_the_start() {
    let gone = |name| Payload::DeleteFile {
        path: file("lab-test", name),
    };
    let deleted = Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]);
    let moved = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: file("lab-test", "zone.toml"),
            content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
        },
        replaced(records_at("other.test", 9000, 8)),
    ]);
    for (name, change) in [("delete", deleted), ("move", moved)] {
        let (dir, manager, _live) = running(40);
        let to = current(&manager);
        generation(
            &manager,
            "edit",
            replaced(records_at("lab.test", 41, 8)),
            NOW + 10,
        );
        generation(&manager, name, change, NOW + 20);
        drop(manager);
        back(&dir, to).unwrap();
        assert!(text(&dir, "lab-test").contains("(40 3600"), "{name}");
        assert_eq!(after_start(&dir, "lab-test", LATER), Ok(42), "{name}");
    }
}

/// A zone that a revision puts back as its row says it was served keeps its serial.
#[test]
fn a_rollback_to_what_the_row_holds_keeps_the_serial() {
    let (dir, manager, _live) = running(40);
    let to = current(&manager);
    add_zone(&manager, "other", 7, NOW + 10);
    drop(manager);
    back(&dir, to).unwrap();
    assert!(text(&dir, "lab-test").contains("(40 3600"));
    assert_eq!(after_start(&dir, "lab-test", LATER), Ok(40));
}

/// A zone that a command deletes and makes again over its journal is listed as unmarked too, so the
/// command that makes it moves its serial past the row. The control: an edit of a zone that no list
/// names keeps its serial, and the start moves it. Break: the gate asks for no zone, which stops
/// `example.test`, or for each zone, which moves `lab.test` in the command.
#[test]
fn a_command_judges_only_a_zone_that_it_lists() {
    let (dir, _) = unbound(1, 1);
    let (meta, records) = {
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let files = manager.files_of(Revision::new(current(&manager))).unwrap();
        let text = |name| String::from_utf8(files[&file("example-test", name)].0.clone()).unwrap();
        (text("zone.toml"), text("records.zone"))
    };
    let gone = |name| Payload::DeleteFile {
        path: file("example-test", name),
    };
    let made = |name, content| Payload::CreateFile {
        path: file("example-test", name),
        content,
    };
    let delete = Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]);
    submitted(&dir, "delete", delete).unwrap();
    let make = Payload::Batch(vec![made("zone.toml", meta), made("records.zone", records)]);
    submitted(&dir, "make", make).unwrap();
    assert!(text(&dir, "example-test").contains("( 3 3600"));
    assert_eq!(after_start(&dir, "example-test", LATER), Ok(3));

    let (dir, manager, _live) = running(40);
    drop(manager);
    submitted(&dir, "edit", replaced(records_at("lab.test", 40, 8))).unwrap();
    assert!(text(&dir, "lab-test").contains("(40 3600"));
    assert_eq!(after_start(&dir, "lab-test", LATER), Ok(41));
}
