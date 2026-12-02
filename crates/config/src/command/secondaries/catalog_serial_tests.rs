//! The serial of a catalog zone under the serial witness, through the manager: a start, a
//! revision, a crash between the row and the publish, the commands of the witness, IXFR out and
//! the judgment of a restore. Each row of the witness is written as it is, which a build with debug
//! assertions alone can do.

use std::sync::Arc;

use dns_proto::{Name, Serial};
use state::{SerialWitness, WitnessRow, WitnessState};
use tadoru_core::UnixSeconds;

use crate::command::journal::updates::tests::generation;
use crate::command::tests::{manager, roots_of};
use crate::command::witness::lists::tests::logged_debug;
use crate::command::{CommandError, ConfigManager, DifferenceLists as Lists, Payload, Replayed};
use crate::live::Live;

const NOW: i64 = 1_791_374_400;
/// The line that the gate logs for a catalog zone that its build moved.
const MOVED: &str =
    "a catalog zone moved its serial past the serial it served, as its records changed";
const CATALOG: &str = "name = \"catalog.invalid\"\nkind = \"catalog\"\n";

/// The apex of the catalog zone.
fn apex() -> Name<'static> {
    Name::from_text("catalog.invalid").unwrap()
}

/// The files of the primary `<label>.test`, a member of the catalog zone.
fn member(label: &str) -> Payload {
    primary(label, "catalog = \"catalog\"\n")
}

/// The `zone.toml` of the primary `<label>.test`, with `extra` after its name and its kind.
fn meta_of(label: &str, extra: &str) -> String {
    format!("name = \"{label}.test\"\nkind = \"primary\"\n{extra}")
}

/// The files of the primary `<label>.test`, with `extra` in its `zone.toml`.
fn primary(label: &str, extra: &str) -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content,
    };
    Payload::Batch(vec![
        file("zone.toml", meta_of(label, extra)),
        file(
            "records.zone",
            format!(
                "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. (1 3600 600 604800 \
                 300)\n@ IN NS ns.{label}.test.\nns IN A 192.0.2.7\n"
            ),
        ),
    ])
}

/// A root whose running revision holds the catalog zone and a member for each of `members`, written
/// by a manager with no witness, as the command line writes with the server stopped.
fn root_with(members: &[&str]) -> tempfile::TempDir {
    let (dir, manager) = manager();
    let manager = manager.with_catalogs();
    let catalog = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/catalog/zone.toml"),
        content: CATALOG.into(),
    };
    generation(&manager, "add-catalog", catalog, NOW);
    for label in members {
        generation(&manager, &format!("add-{label}"), member(label), NOW);
    }
    dir
}

/// The catalog zone with the members `members` at `serial`, with the timers of the built-in
/// `[zones]`.
fn build_at(serial: u32, members: &[&str]) -> zone::Zone {
    let listings: Vec<zone::catalog::Listing> = members
        .iter()
        .map(|label| {
            let name = Name::from_text(&format!("{label}.test")).unwrap();
            zone::catalog::Listing::new(name, zone::catalog::Epoch::new(0))
        })
        .collect();
    let id = zone::ZoneId::new("catalog").unwrap();
    let timers = zone::catalog::Timers::new(3600, 900);
    zone::catalog::build(id, apex(), &listings, Serial::new(serial), timers).unwrap()
}

/// The row of the catalog zone at `serial`, in `state`, with the digest of its build with
/// `members`.
fn row_for(serial: u32, members: &[&str], state: WitnessState) -> WitnessRow {
    WitnessRow {
        apex: apex().wire().to_ascii_lowercase(),
        first: Serial::new(serial),
        serial: Serial::new(serial),
        digest: Some(build_at(serial, members).digest().octets()),
        digest_version: zone::ContentDigest::VERSION,
        state,
        zone_id: Some(String::from("catalog")),
        served_at: UnixSeconds::new(NOW),
        max_expire: None,
        spent_at: None,
    }
}

/// Write `row` into the witness of `dir` as it is.
fn seat(dir: &tempfile::TempDir, row: &WitnessRow) {
    let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
    store.write_row_as_is(row).unwrap();
}

/// The row of the catalog zone in the witness of `dir`, read with no server.
fn row_of(dir: &tempfile::TempDir) -> Option<WitnessRow> {
    let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
    let wire = apex().wire().to_ascii_lowercase();
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == wire)
}

/// A start over `dir` at `now` in the order of the binary, with catalog zones on: the witness, the
/// recovery, then the replay and its publish, which fails as a crash before it where `lands` is
/// false.
fn start(dir: &tempfile::TempDir, now: i64, lands: bool) -> Started {
    start_with(dir, now, lands, Lists::Off)
}

/// What a start gives a test: the manager, where it publishes, and the replay.
type Started = (ConfigManager, Arc<Live>, Result<Replayed, CommandError>);

/// [`start`] with the lists of differences `lists`.
fn start_with(dir: &tempfile::TempDir, now: i64, lands: bool, lists: Lists) -> Started {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_catalogs()
        .with_difference_lists(lists);
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let replayed = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| match lands {
            true => {
                live.publish(snapshot);
                Ok(())
            }
            false => Err(CommandError::Storage(state::StoreError::Refused {
                problem: String::from("the test stops the start before its publish"),
            })),
        });
    (manager, live, replayed)
}

/// The serial of the catalog zone that `live` serves, and its stop.
fn served(live: &Live) -> (u32, Option<String>) {
    let published = live.load();
    let zone = published
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .unwrap();
    let serial = zone.held_soa().map_or(0, |soa| soa.serial.value());
    (serial, zone.stopped().map(str::to_owned))
}

/// The seconds since 1970 now.
fn seconds() -> u32 {
    crate::zones::serial_without_row().value()
}

/// A start whose revision gives the records of the row serves at the serial of the row and writes
/// no row. Break: the build moves past a row whose records are its own, so the serial and the row
/// change.
#[test]
fn a_start_with_nothing_changed_moves_no_serial_and_writes_no_row() {
    let dir = root_with(&["a"]);
    seat(&dir, &row_for(9, &["a"], WitnessState::Served));
    let before = row_of(&dir);
    let (manager, live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    assert_eq!(served(&live), (9, None));
    drop(manager);
    assert_eq!(row_of(&dir), before, "no row is written");
    let (manager, live, replayed) = start(&dir, NOW + 20, true);
    replayed.unwrap();
    assert_eq!(served(&live), (9, None));
    drop(manager);
    assert_eq!(row_of(&dir), before, "a second start writes none either");
}

/// A revision that adds a member moves the serial of the catalog zone to the seconds since 1970,
/// past a row behind them, and to the row plus 1 past a row ahead of them. The row takes the
/// serial and the digest of the moved build, and keeps its first serial, and the log says so once.
/// Breaks: the build keeps the serial of the row, which serves new records at it, and a move by
/// `increment` alone.
#[test]
fn a_change_of_the_members_moves_the_serial() {
    let ahead = seconds().wrapping_add(1_000_000);
    for row in [9, ahead] {
        let dir = root_with(&["a"]);
        seat(&dir, &row_for(row, &["a"], WitnessState::Served));
        let (manager, live, replayed) = start(&dir, NOW + 10, true);
        replayed.unwrap();
        assert_eq!(served(&live), (row, None));
        let before = seconds();
        let logs = logged_debug(|| {
            generation(&manager, "add-b", member("b"), NOW + 20);
        });
        let after = seconds();
        let lines: Vec<&str> = logs.lines().filter(|text| text.contains(MOVED)).collect();
        assert!(
            matches!(lines.as_slice(), [one] if one.contains(&format!("from={row}"))),
            "{logs}"
        );
        let (serial, stop) = served(&live);
        assert_eq!(stop, None);
        match row == ahead {
            true => assert_eq!(serial, ahead.wrapping_add(1)),
            false => assert!(before <= serial && serial <= after, "{before} {serial}"),
        }
        drop(manager);
        let written = row_of(&dir).unwrap();
        assert_eq!(
            (written.first, written.serial),
            (Serial::new(row), Serial::new(serial))
        );
        let digest = build_at(serial, &["a", "b"]).digest().octets();
        assert_eq!(written.digest, Some(digest));
    }
}

/// A crash between the row and the publish serves the same serial at the next start, which judges
/// it `Same` and writes no row: at the start, whose publish fails after its rows, and in a
/// revision, which stops before its flip. The row of the crash is the moved one, which is the
/// control, and the start logs the move once its row is written. Breaks: the build reads the
/// serial of the row and not its digest, so the start after the crash moves the serial again, and
/// no line of the move from the gate of the start.
#[test]
fn a_crash_between_the_row_and_the_publish_serves_the_same_serial() {
    // The start: the members changed with the server stopped.
    let dir = root_with(&["a", "b"]);
    seat(&dir, &row_for(9, &["a"], WitnessState::Served));
    let mut started = None;
    let logs = logged_debug(|| started = Some(start(&dir, NOW + 10, false)));
    let (manager, _live, replayed) = started.unwrap();
    replayed.expect_err("the publish fails");
    drop(manager);
    let lines: Vec<&str> = logs.lines().filter(|text| text.contains(MOVED)).collect();
    assert!(
        matches!(lines.as_slice(), [one] if one.contains("from=9")),
        "the start logs the move once its row is written: {logs}"
    );
    let crashed = row_of(&dir).unwrap();
    assert_ne!(
        crashed.serial,
        Serial::new(9),
        "the row moved before the publish"
    );
    let (manager, live, replayed) = start(&dir, NOW + 20, true);
    replayed.unwrap();
    assert_eq!(served(&live), (crashed.serial.value(), None));
    drop(manager);
    assert_eq!(row_of(&dir), Some(crashed.clone()));

    // A revision: the rows are written, and the flip does not come.
    let dir = root_with(&["a"]);
    seat(&dir, &row_for(9, &["a"], WitnessState::Served));
    let (manager, _live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command("add-b", member("b")),
            NOW + 20,
        )
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crash.is_err(), "the crash came before the flip");
    drop(manager);
    let crashed = row_of(&dir).unwrap();
    assert_ne!(
        crashed.serial,
        Serial::new(9),
        "the row moved before the flip"
    );
    let (manager, live, replayed) = start(&dir, NOW + 30, true);
    replayed.unwrap();
    assert_eq!(served(&live), (crashed.serial.value(), None));
    drop(manager);
    assert_eq!(row_of(&dir), Some(crashed));
}

/// A lost history stops the catalog zone with `witness-history-lost`. `accept` with the server
/// stopped writes its row at the serial and the digest of its build, and the next start serves it
/// at that serial and writes no row. Break: leave the catalog zone out of the stops of a lost
/// history, and it serves before `accept`.
#[test]
fn a_lost_history_stops_the_catalog_until_accept() {
    let dir = root_with(&["a"]);
    let (manager, _live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    drop(manager);
    std::fs::remove_file(dir.path().join("state").join("serials.sqlite")).unwrap();
    let (manager, live, replayed) = start(&dir, NOW + 20, true);
    replayed.unwrap();
    let (_, stop) = served(&live);
    let stop = stop.expect("the catalog zone stops");
    assert!(
        stop.starts_with(crate::command::STOP_HISTORY_LOST),
        "{stop}"
    );
    drop(manager);
    let stopped = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_catalogs();
    let accepted = stopped
        .witness()
        .accept_witness(None, "uid:1000", NOW + 30)
        .unwrap();
    assert!(accepted.left_out.is_empty(), "{:?}", accepted.left_out);
    drop(stopped);
    let row = row_of(&dir).expect("accept wrote the row");
    assert_eq!(row.state, WitnessState::Served);
    let digest = build_at(row.serial.value(), &["a"]).digest().octets();
    assert_eq!(row.digest, Some(digest));
    let (manager, live, replayed) = start(&dir, NOW + 40, true);
    replayed.unwrap();
    assert_eq!(served(&live), (row.serial.value(), None));
    drop(manager);
    assert_eq!(row_of(&dir), Some(row));
}

/// A fenced row stops the catalog zone with `witness-fenced`. `accept` with the server stopped
/// builds it from the rows of the store, as the next start does: at the row where its records are
/// those of the row, and past it where they differ, here the row plus 1, as the row is ahead of
/// the seconds. The next start serves that serial. Break: a command that keeps no copy of the rows
/// builds the zone at the seconds, behind the row, and `accept` leaves it out.
#[test]
fn accept_takes_a_fenced_catalog_at_the_serial_of_its_build() {
    let ahead = seconds().wrapping_add(1_000_000);
    for (members, to) in [(["a", "b"], ahead), (["a", "c"], ahead.wrapping_add(1))] {
        let dir = root_with(&["a", "b"]);
        seat(&dir, &row_for(ahead, &members, WitnessState::Fenced));
        let (manager, live, replayed) = start(&dir, NOW + 10, true);
        replayed.unwrap();
        let stop = served(&live).1.expect("the catalog zone stops");
        assert!(stop.starts_with(crate::command::STOP_FENCED), "{stop}");
        drop(manager);
        let stopped = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_catalogs();
        let accepted = stopped
            .witness()
            .accept_witness(None, "uid:1000", NOW + 20)
            .unwrap();
        assert!(accepted.left_out.is_empty(), "{:?}", accepted.left_out);
        drop(stopped);
        let row = row_of(&dir).unwrap();
        assert_eq!((row.serial.value(), row.state), (to, WitnessState::Served));
        let (manager, live, replayed) = start(&dir, NOW + 30, true);
        replayed.unwrap();
        assert_eq!(served(&live), (to, None));
        drop(manager);
    }
}

/// `list` shows the row of a catalog zone. `raise` writes a row with no digest, past which the
/// next start moves the catalog zone, to the row plus 1, as it is ahead of the seconds. `reset`
/// starts the history again at that serial, and the next start serves at it and writes no row.
/// Break: build the catalog zone at the serial of its row whatever its digest, so the start after
/// the raise serves at the raised serial with no digest in its row.
#[test]
fn raise_reset_and_list_take_a_catalog() {
    let dir = root_with(&["a"]);
    seat(&dir, &row_for(9, &["a"], WitnessState::Served));
    let (manager, _live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    drop(manager);
    drop(state::Owner::take(&dir.path().join("state")).unwrap());
    let listed = crate::command::witness_list(&roots_of(&dir)).unwrap();
    let crate::command::WitnessListing::Read { rows, .. } = listed else {
        panic!("{listed:?}");
    };
    let wire = apex().wire().to_ascii_lowercase();
    assert!(rows.rows.iter().any(|row| row.apex == wire), "{rows:?}");
    let raised = seconds().wrapping_add(1_000_000);
    let stopped = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_catalogs();
    stopped
        .witness()
        .raise_witness(
            "catalog.invalid",
            Serial::new(raised),
            None,
            None,
            "uid:1000",
            NOW + 20,
        )
        .unwrap();
    drop(stopped);
    assert_eq!(row_of(&dir).unwrap().digest, None);
    let (manager, live, replayed) = start(&dir, NOW + 30, true);
    replayed.unwrap();
    assert_eq!(served(&live), (raised.wrapping_add(1), None));
    drop(manager);
    let row = row_of(&dir).unwrap();
    assert_eq!(row.serial.value(), raised.wrapping_add(1));
    assert_eq!(
        row.digest,
        Some(build_at(raised.wrapping_add(1), &["a"]).digest().octets())
    );
    let stopped = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_catalogs();
    stopped
        .witness()
        .reset_witness("catalog.invalid", "uid:1000", NOW + 40)
        .unwrap();
    drop(stopped);
    let reset = row_of(&dir).unwrap();
    assert_eq!((reset.first, reset.serial), (row.serial, row.serial));
    let (manager, live, replayed) = start(&dir, NOW + 50, true);
    replayed.unwrap();
    assert_eq!(served(&live), (row.serial.value(), None));
    drop(manager);
    assert_eq!(row_of(&dir), Some(reset), "the start writes no row");
}

/// A catalog zone whose row lies past the bound from its first serial stops at the next start
/// with `witness-bound`, and its row stays. The build has no row to read and takes the seconds,
/// which the stop holds back. Break: leave a catalog zone out of the stop of a row past the bound,
/// so it serves at the seconds.
#[test]
fn a_catalog_whose_row_is_past_the_bound_stops() {
    let dir = root_with(&["a"]);
    let mut past = row_for(9, &["a"], WitnessState::Served);
    past.serial = Serial::new(9_u32.wrapping_add(1 << 31));
    seat(&dir, &past);
    let (manager, live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    let stop = served(&live).1.expect("the catalog zone stops");
    assert!(stop.starts_with(crate::command::STOP_BOUND), "{stop}");
    drop(manager);
    let (store, _) = SerialWitness::open(&dir.path().join("state")).unwrap();
    let rows = store.read_all().unwrap();
    let wire = apex().wire().to_ascii_lowercase();
    assert!(
        rows.past_bound
            .iter()
            .any(|row| row.apex == wire && row.serial == past.serial)
    );
}

/// A failed write of the row refuses the revision that adds a member: the catalog zone serves on
/// at the serial of its row, with its old member alone, and the row stays as it was. Two cases:
/// a new zone that is a member, whose own row goes into the same write, and a primary that serves
/// already and only names the catalog, which keeps its row, so the row of the catalog is the one
/// write. The control of each is the same revision once the store writes again, which moves the
/// serial. Breaks: let a failed write of the rows pass, so the revision lands with no row behind
/// its serial, and leave the row of a catalog out of the writes of a generation, which the second
/// case finds at the refused write, and the first only at the row of its control.
#[test]
fn a_failed_row_refuses_the_revision_of_a_new_member() {
    for joins in [false, true] {
        let dir = root_with(&["a"]);
        let named = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/b-test/zone.toml"),
            content: meta_of("b", "catalog = \"catalog\"\n"),
        };
        let change = match joins {
            false => member("b"),
            true => {
                let manager = ConfigManager::open(&roots_of(&dir))
                    .unwrap()
                    .with_catalogs();
                generation(&manager, "add-b", primary("b", ""), NOW);
                named
            }
        };
        seat(&dir, &row_for(9, &["a"], WitnessState::Served));
        let before = row_of(&dir);
        let (manager, live, replayed) = start(&dir, NOW + 10, true);
        replayed.unwrap();
        assert_eq!(served(&live), (9, None), "{joins}");
        let running = manager.generations.current().unwrap();
        manager.fail_next_witness_write_for_tests();
        let refused = manager.submit(
            crate::command::tests::command("join-b", change.clone()),
            NOW + 20,
        );
        assert!(
            matches!(refused, Err(CommandError::Storage(_))),
            "{joins}: {refused:?}"
        );
        assert_eq!(manager.generations.current().unwrap(), running, "no flip");
        assert_eq!(served(&live), (9, None));
        let published = live.load();
        let catalog = published
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "catalog")
            .unwrap();
        assert_eq!(catalog.digest(), build_at(9, &["a"]).digest());
        assert_eq!(row_of(&dir), before, "the row stays");
        generation(&manager, "join-b-again", change, NOW + 30);
        assert_ne!(served(&live).0, 9, "the control moves");
        drop(manager);
        assert_ne!(row_of(&dir), before);
    }
}

/// A revision that changes `query_from` alone keeps the serial of a catalog zone with members, and
/// writes no row. Break: move the build past a row whose records are its own.
#[test]
fn a_revision_of_query_from_alone_keeps_the_serial() {
    let dir = root_with(&["a"]);
    seat(&dir, &row_for(9, &["a"], WitnessState::Served));
    let before = row_of(&dir);
    let (manager, live, replayed) = start(&dir, NOW + 10, true);
    replayed.unwrap();
    let text = format!("{CATALOG}query_from = [\"127.0.0.0/8\", \"::1/128\", \"192.0.2.53/32\"]\n");
    let edit = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/catalog/zone.toml"),
        content: text,
    };
    generation(&manager, "edit-catalog", edit, NOW + 20);
    assert_eq!(served(&live), (9, None));
    let published = live.load();
    let zone = published
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .unwrap();
    assert_eq!(zone.overrides().query_from().map(<[_]>::len), Some(3));
    drop(manager);
    assert_eq!(row_of(&dir), before);
}

/// IXFR out of a catalog zone: the revision that adds a member gives the list of differences of
/// the catalog zone one difference, from the serial of the row to the moved serial, which applied
/// strictly to the zone before gives the zone after. The catalog lists 16 members, so the
/// difference is smaller than the whole zone. Break: publish the zones of a generation as fresh
/// zones, whose lists start empty.
#[test]
fn ixfr_out_of_a_catalog_sends_the_difference() {
    use crate::command::witness::lists::tests::{applies, serials, zone_of};
    let labels: Vec<String> = (0..16).map(|at| format!("m{at:02}")).collect();
    let listed: Vec<&str> = labels.iter().map(String::as_str).collect();
    let dir = root_with(&listed);
    seat(&dir, &row_for(9, &listed, WitnessState::Served));
    let (manager, live, replayed) = start_with(&dir, NOW + 10, true, Lists::Kept);
    replayed.unwrap();
    assert_eq!(served(&live), (9, None));
    let before = zone_of(&live, "catalog");
    generation(&manager, "add-new", member("new"), NOW + 20);
    let (serial, _) = served(&live);
    assert_ne!(serial, 9);
    assert_eq!(serials(&live, "catalog"), Some(vec![(9, serial)]));
    applies(&live, "catalog", &before);
}

/// The judgment of a restore builds the catalog zone of the revision that it puts back from the
/// whole row after the restore: one whose records differ moves, which the preview names as a move
/// from the row, a fenced one stops, and one whose records are those of the row gives no line.
/// Break: pass the serial of the row alone, so the build moves past every row, and the third case
/// gives a line.
#[test]
fn a_restore_judges_a_catalog_from_the_whole_row() {
    let dir = root_with(&["a", "b"]);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let directory = manager.generations.directory(revision);
    drop(manager);
    let roots = roots_of(&dir);
    let cases = [
        (
            ["a", "c"],
            WitnessState::Served,
            "its serial moves from 9 to ",
        ),
        (
            ["a", "c"],
            WitnessState::Fenced,
            crate::command::STOP_FENCED,
        ),
        (["a", "b"], WitnessState::Served, ""),
    ];
    for (members, state, words) in cases {
        let row = row_for(9, &members, state);
        let preflight = crate::command::WitnessPreflight {
            here: crate::command::WitnessHereKind::Own { lost: false },
            settled: Vec::new(),
            merge: None,
            witnessed: true,
            lost: false,
            lost_cause: None,
            rows: [(
                row.apex.clone(),
                crate::command::RestoredRow {
                    content: row.content(),
                    spent_at: None,
                },
            )]
            .into_iter()
            .collect(),
            past_bound: std::collections::BTreeMap::new(),
            dry_run: false,
        };
        let rows = |apex: &Name<'_>| preflight.witnessed(apex);
        let restored = crate::command::snapshot_in(&directory, &roots, revision, &rows).unwrap();
        let lines: Vec<String> = crate::command::restore_judgments(&restored, &preflight, NOW)
            .iter()
            .map(crate::command::RestoreJudgment::line)
            .collect();
        match words.is_empty() {
            true => assert_eq!(lines, Vec::<String>::new()),
            false => assert!(
                matches!(lines.as_slice(), [line] if line.contains(words)),
                "{lines:?}"
            ),
        }
    }
}
