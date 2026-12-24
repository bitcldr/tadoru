//! The tests of the open of the state file at a start: the first make, the check of the part, the
//! salvage and its publication, and the locks that the step takes.

use std::sync::mpsc;
use std::time::Duration;

use rusqlite::Connection;

use super::*;
use crate::publish::hooks;
use crate::publish::{Event, FILE};
use crate::record_times::tests::{point, raw, start, unchecked, written};
use crate::record_times::{Switch, Timed, TimesWrite};

/// The longest that a step of a test may take: only a hang meets it.
const HANG: Duration = Duration::from_secs(60);

/// The state root `root`, held open as a restore holds it.
fn pinned(root: &Path) -> crate::backup::PinnedRoot {
    crate::backup::PinnedRoot::open(root).unwrap()
}

fn opened(root: &Path) -> Result<OpenedState, StateFileError> {
    open_at_start(root, &mut |_| {})
}

/// The names under `root` that start with the name of the state file, the file itself aside.
fn beside(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(FILE) && name != FILE)
        .collect();
    names.sort();
    names
}

/// The bytes of each name under `root` that starts with the name of the state file.
fn bytes_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(FILE))
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

fn timed(n: u32) -> Timed {
    Timed::new(
        n,
        Switch::On,
        tadoru_core::UnixSeconds::new(1 + i64::from(n)),
    )
    .unwrap()
}

/// Run `body` on a thread of its own, and fail where it runs past [`HANG`]: a step that waits for
/// a lock of its own process never ends.
fn bounded<T: Send + 'static>(what: &str, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(body());
    });
    received
        .recv_timeout(HANG)
        .unwrap_or_else(|_| panic!("{what} ran past {HANG:?}"))
}

/// A new state root has `state.sqlite`, with the part of the times at the newest step and no row,
/// no store of the times of its own, and no file of a publication. Break: make the part in a file
/// of its own.
#[test]
fn a_new_state_root_has_the_state_file_and_no_store_of_the_times() {
    let root = tempfile::tempdir().unwrap();
    let mut state = opened(root.path()).unwrap();
    let times = state.record_times().unwrap();
    assert_eq!(times.found, TimesFound::Made);
    assert!(times.zones.is_empty());
    drop(times);
    assert!(root.path().join(FILE).is_file());
    assert!(!root.path().join(crate::older_build::RECORD_TIMES).exists());
    assert_eq!(beside(root.path()), Vec::<String>::new());
    let version: u32 = raw(root.path())
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'record_times'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    // A second open from the same start is refused, so a part opens once.
    assert!(matches!(
        state.record_times(),
        Err(StoreError::Refused { .. })
    ));
    assert_eq!(
        opened(root.path()).unwrap().times.unwrap().0,
        TimesFound::Read
    );
}

/// Every row of each table of the state file but those of the part of the times and the versions.
fn other_rows(root: &Path) -> Vec<String> {
    let connection = raw(root);
    let mut names = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = names
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|name: &String| !["points", "times", "schema_parts"].contains(&name.as_str()))
        .collect();
    let mut held = Vec::new();
    for name in names {
        let mut rows = connection
            .prepare(&format!("SELECT * FROM \"{name}\""))
            .unwrap();
        let width = rows.column_count();
        let mut found = rows.query([]).unwrap();
        while let Some(row) = found.next().unwrap() {
            let values: Vec<rusqlite::types::Value> =
                (0..width).map(|at| row.get(at).unwrap()).collect();
            held.push(format!("{name}: {values:?}"));
        }
    }
    held
}

/// The start of this build empties a part of version 1 once: no point and no row stays, at the
/// files or in a journal, with the part read as whole and every row of the other parts as it was.
/// The next start deletes nothing. Break: delete the points alone, and the rows stay with no zone.
#[test]
fn the_step_to_version_2_empties_the_part_once() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(written(root.path()).len(), 2);
    raw(root.path())
        .execute_batch("UPDATE schema_parts SET version = 1 WHERE part = 'record_times'")
        .unwrap();
    let before = other_rows(root.path());
    let first = start(root.path());
    assert_eq!(first.found, TimesFound::Read);
    assert!(first.zones.is_empty());
    let left: (i64, i64, i64) = raw(root.path())
        .query_row(
            "SELECT (SELECT count(*) FROM points), (SELECT count(*) FROM times),
                    (SELECT version FROM schema_parts WHERE part = 'record_times')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(left, (0, 0, 2));
    assert_eq!(other_rows(root.path()), before);
    drop(first);
    let rows = written(root.path());
    assert_eq!(start(root.path()).zones, rows, "the step ran once");
}

/// Each value that the checks refuse, and a part past the build, makes the part damaged: the start
/// makes it again empty in a new file, the damaged file goes aside, and a second damage takes the
/// second name. The values go in with the checks of the schema off, as a damaged page holds them.
/// Breaks: drop any one check of `point_of` or `row_of`, or read a part past the build.
#[test]
fn a_value_that_fails_a_check_salvages_the_part() {
    let cases = [
        "UPDATE times SET digest = zeroblob(31) WHERE zone = 'b'",
        "UPDATE times SET ttl = 2147483648",
        "UPDATE times SET off = 2",
        "UPDATE times SET at = 0",
        "UPDATE times SET at = 253402300800",
        "UPDATE points SET journal = zeroblob(15) WHERE zone = 'a'",
        "UPDATE points SET journal = NULL WHERE zone = 'a'",
        "UPDATE points SET revision = -1",
        "UPDATE points SET zone = 'A-Zone' WHERE zone = 'b'",
        "DELETE FROM points WHERE zone = 'a'",
        "UPDATE schema_parts SET version = 3 WHERE part = 'record_times'",
        "DROP TABLE times",
    ];
    for (n, case) in cases.iter().enumerate() {
        let root = tempfile::tempdir().unwrap();
        written(root.path());
        unchecked(root.path(), case);
        let again = start(root.path());
        assert!(
            matches!(&again.found, TimesFound::Damaged { moved, .. } if !moved.is_empty()),
            "case {n}: {case}: {:?}",
            again.found
        );
        assert!(again.zones.is_empty(), "case {n}: {case}");
        assert!(again.store.read_all().unwrap().is_empty(), "case {n}");
        drop(again);
        written(root.path());
        unchecked(root.path(), case);
        assert!(matches!(
            start(root.path()).found,
            TimesFound::Damaged { .. }
        ));
        let aside = beside(root.path());
        assert!(
            aside.contains(&String::from("state.sqlite.damaged"))
                && aside.contains(&String::from("state.sqlite.damaged.2")),
            "case {n}: {aside:?}"
        );
    }
}

/// The number of the first page of `file` after `from` whose bytes hold `needle`.
fn page_holding(file: &[u8], from: usize, needle: &[u8]) -> usize {
    (from..file.len() / 4096)
        .find(|page| {
            file[page * 4096..(page + 1) * 4096]
                .windows(needle.len())
                .any(|window| window == needle)
        })
        .expect("a page holds the bytes")
}

/// A damaged page of `times` makes the part come back empty within a bounded time, and the start
/// waits for no lock of the accounts: a second take of them in the same process would wait for
/// its own hold. Breaks: take the locks of the accounts again in the salvage (the start never
/// ends), or check the whole file with no check of the tables of the part (the start refuses).
#[test]
fn a_damaged_page_of_times_comes_back_empty_in_a_bounded_time() {
    let root = tempfile::tempdir().unwrap();
    let rows: Vec<([u8; 32], Timed)> = (0..2000u32)
        .map(|n| (blake3::hash(&n.to_le_bytes()).into(), timed(n)))
        .collect();
    start(root.path())
        .store
        .write("a", TimesWrite::Whole { rows: &rows }, &point(1))
        .unwrap();
    let path = root.path().join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let digest: [u8; 32] = blake3::hash(&1000u32.to_le_bytes()).into();
    let page = page_holding(&bytes, 2, &digest);
    bytes[page * 4096..(page + 1) * 4096].fill(0x5a);
    std::fs::write(&path, bytes).unwrap();
    let state_root = root.path().to_path_buf();
    let (found, waits) = bounded("the start over a damaged page", move || {
        let mut waits = Vec::new();
        let mut state = open_at_start(&state_root, &mut |waiting| waits.push(waiting)).unwrap();
        (state.record_times().unwrap(), waits)
    });
    assert!(
        matches!(&found.found, TimesFound::Damaged { problem, .. } if problem.contains("times")),
        "{:?}",
        found.found
    );
    assert!(found.zones.is_empty());
    assert!(found.store.read_all().unwrap().is_empty());
    assert_eq!(waits, Vec::<Waiting>::new());
}

/// A part with a `-wal` that holds its last rows, as a server that stopped with the part open
/// leaves it, and those rows damaged in the log: the revision of the point breaks its rule. Gives
/// the bytes of the log.
fn damaged_with_a_log(root: &Path) -> Vec<u8> {
    let store = start(root).store;
    store
        .write(
            "a",
            TimesWrite::Whole {
                rows: &[([1; 32], timed(1))],
            },
            &point(1),
        )
        .unwrap();
    let connection = raw(root);
    connection
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE points SET revision = -1;",
        )
        .unwrap();
    let wal = root.join(format!("{FILE}-wal"));
    let shm = root.join(format!("{FILE}-shm"));
    let (log, index) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    drop(connection);
    drop(store);
    std::fs::write(&wal, &log).unwrap();
    std::fs::write(&shm, index).unwrap();
    log
}

/// The revision of the point of zone `a` in the database `path`, read with no authorizer.
fn revision_in(path: &Path) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT revision FROM points WHERE zone = 'a'", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// A stop after each act of the publication of a salvage, then a start: the start ends with the
/// part empty in a new file, no marker, no new file, no log of the damaged file beside the new
/// one, and the damaged rows kept aside, folded into the damaged file by the close of the check.
/// Breaks: rename the new file before the side files move, or a start that does not finish by the
/// marker.
#[test]
fn a_stop_at_each_act_of_the_salvage_finishes_at_the_next_start() {
    let events = [
        Event::SyncedNew,
        Event::WroteMarker,
        Event::SyncedMarker,
        Event::PlacedMarker,
        Event::SyncedPlaced,
        Event::MovedFile,
        Event::SyncedMoves,
        Event::Renamed,
        Event::SyncedRename,
        Event::DeletedMarker,
    ];
    for event in events {
        let root = tempfile::tempdir().unwrap();
        let log = damaged_with_a_log(root.path());
        hooks::set(None, Some(event));
        let stopped = opened(root.path());
        hooks::set(None, None);
        assert!(
            matches!(&stopped, Err(StateFileError::Publish(error)) if error.to_string().contains(hooks::STOPPED)),
            "{event:?}: {stopped:?}"
        );
        let again = start(root.path());
        assert!(again.zones.is_empty(), "{event:?}");
        assert!(again.store.read_all().unwrap().is_empty(), "{event:?}");
        drop(again);
        for name in [sqlite_base::part::MARKER, crate::publish::NEW_FILE] {
            assert!(!root.path().join(name).exists(), "{event:?}: {name}");
        }
        assert_eq!(
            revision_in(&root.path().join("state.sqlite.damaged")),
            -1,
            "{event:?}: the damaged rows are kept aside"
        );
        let wal = root.path().join(format!("{FILE}-wal"));
        assert!(
            !std::fs::read(&wal).is_ok_and(|now| now == log),
            "{event:?}: the old log stands beside the new file"
        );
    }
}

/// Write `next` as the number of the next page of the overflow page `page` of `file`.
fn chain_to(file: &mut [u8], page: usize, next: u32) {
    file[page * 4096..page * 4096 + 4].copy_from_slice(&next.to_be_bytes());
}

/// The overflow pages of the long zone of `file`, in the order of their chain: the pages whose
/// bytes after the pointer are the letter of the zone.
fn overflow_pages(file: &[u8]) -> Vec<usize> {
    let pages: Vec<usize> = (1..file.len() / 4096)
        .filter(|page| {
            file[page * 4096 + 4..page * 4096 + 260]
                .iter()
                .all(|byte| *byte == b'q')
        })
        .collect();
    let next = |page: usize| {
        let at = page * 4096;
        usize::try_from(u32::from_be_bytes(file[at..at + 4].try_into().unwrap())).unwrap()
    };
    // The first is the page that no other page of the chain names.
    let first = *pages
        .iter()
        .find(|page| !pages.iter().any(|other| next(*other) == **page + 1))
        .unwrap();
    let mut chain = vec![first];
    while let Some(&last) = chain.last() {
        let following = next(last);
        if following == 0 {
            break;
        }
        chain.push(following - 1);
    }
    chain
}

/// A part with one point whose zone is 20,000 octets, which its overflow pages hold, and beside it
/// a table that stands for the pages of another part, in a state file closed after.
fn long_zone(root: &Path) {
    drop(start(root));
    let connection = raw(root);
    connection
        .execute_batch(
            "CREATE TABLE ledger_pages (body BLOB);
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20)
             INSERT INTO ledger_pages SELECT zeroblob(3000) FROM n;
             PRAGMA ignore_check_constraints = ON;
             INSERT INTO points (zone, version, revision, record, files, journal, sequence)
             VALUES (replace(hex(zeroblob(10000)), '0', 'q'), zeroblob(16), 1, zeroblob(32),
                     zeroblob(32), NULL, 0);",
        )
        .unwrap();
    drop(connection);
}

/// A chain of overflow pages that loops, and a chain that runs into the pages of another table: the
/// check of the structure of the part ends, finds the pages, and the part comes back empty. A cell
/// that holds a value past the longest that a read takes ends its check too, and the part comes
/// back empty: the `CHECK` of its column, which `integrity_check` holds, refuses it before any read
/// of the rows. A check that followed a loop with no end of its own would never end. The control:
/// the long zone with no damage of its pages fails only the `CHECK` of its column. Breaks: check no
/// structure before the rows (a loop is found by no read of a row), or follow a chain past a page
/// that it saw.
#[test]
fn a_chain_that_loops_runs_on_or_claims_too_much_ends_and_the_part_comes_back_empty() {
    type Damage = fn(&Path);
    // The words of `integrity_check` for a chain of pages that it does not walk whole, which no
    // check of a constraint of a row gives. A chain into the pages of another table makes the check
    // itself fail, as a malformed file.
    let structure = "page";
    let cases: [(&str, Damage, &str); 3] = [
        (
            "a loop",
            |root| {
                long_zone(root);
                let path = root.join(FILE);
                let mut file = std::fs::read(&path).unwrap();
                let chain = overflow_pages(&file);
                assert!(chain.len() >= 4, "{chain:?}");
                let first = u32::try_from(chain[0] + 1).unwrap();
                chain_to(&mut file, *chain.last().unwrap(), first);
                std::fs::write(path, file).unwrap();
            },
            structure,
        ),
        (
            "a chain into another table",
            |root| {
                long_zone(root);
                let path = root.join(FILE);
                let root_page: u32 = raw(root)
                    .query_row(
                        "SELECT rootpage FROM sqlite_master WHERE name = 'ledger_pages'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                let mut file = std::fs::read(&path).unwrap();
                let chain = overflow_pages(&file);
                chain_to(&mut file, chain[1], root_page);
                std::fs::write(path, file).unwrap();
            },
            "malformed",
        ),
        (
            "a value past the bound",
            |root| {
                written(root);
                unchecked(
                    root,
                    "INSERT INTO points (zone, version, revision, record, files, journal, sequence)
                     VALUES ('big', zeroblob(16), 1, zeroblob(32), zeroblob(17 * 1024 * 1024),
                             NULL, 0);",
                );
            },
            "points",
        ),
    ];
    for (case, damage, words) in cases {
        let root = tempfile::tempdir().unwrap();
        damage(root.path());
        let state_root = root.path().to_path_buf();
        let found = bounded(case, move || start(&state_root));
        assert!(
            matches!(&found.found, TimesFound::Damaged { problem, .. }
                if problem.to_lowercase().contains(words)),
            "{case}: {:?}",
            found.found
        );
        assert!(found.zones.is_empty(), "{case}");
        assert!(found.store.read_all().unwrap().is_empty(), "{case}");
    }
    let root = tempfile::tempdir().unwrap();
    long_zone(root.path());
    let found = start(root.path());
    assert!(
        matches!(&found.found, TimesFound::Damaged { problem, .. }
            if !problem.to_lowercase().contains(structure)
                && !problem.contains("malformed")
                && problem.contains("CHECK constraint failed in points")),
        "{:?}",
        found.found
    );
}

/// A file with a valid older schema, its part not made yet, in write-ahead logging with a log and
/// an index beside it, and another application id: the start refuses, and every name stays byte for
/// byte as it was, with nothing moved aside. A migration before the check of the id would make the
/// tables of the part. Break: check the id after the open of SQLite alone, which folds the log.
#[test]
fn a_file_of_another_application_refuses_and_stays_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(FILE);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE schema_parts (
                 part    TEXT PRIMARY KEY NOT NULL CHECK (length(part) BETWEEN 1 AND 32),
                 version INTEGER NOT NULL CHECK (version >= 1)
             ) STRICT, WITHOUT ROWID;
             PRAGMA application_id = 7;",
        )
        .unwrap();
    let wal = root.path().join(format!("{FILE}-wal"));
    let shm = root.path().join(format!("{FILE}-shm"));
    let (log, index) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    drop(connection);
    std::fs::write(&wal, log).unwrap();
    std::fs::write(&shm, index).unwrap();
    let before = bytes_of(root.path());
    assert_eq!(before.len(), 3);
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::NotTheStateFile { .. })
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// The part `serials` at each version that a file can hold, the versions before `applied`,
/// `quarantine` and `uncovered` came included, passes its check of structure, and then migrates.
/// A check of the tables of the build would find those tables missing in an older file. Break:
/// check the tables of the newest version.
#[test]
fn every_version_of_the_witness_passes_its_check_and_migrates() {
    let steps = crate::witness::MIGRATIONS;
    let newest = steps.iter().map(|step| step.version).max().unwrap();
    let mut checked = 0;
    for version in 0..=newest {
        if version > 0 && !steps.iter().any(|step| step.version == version) {
            continue;
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(FILE);
        let connection = sqlite_base::part::make(&path).unwrap();
        let older = &steps[..steps
            .iter()
            .take_while(|step| step.version <= version)
            .count()];
        sqlite_base::part::migrate_part(&connection, &path, Part::Serials, older).unwrap();
        let structure = check::structure(&connection, &path, Part::Serials, steps).unwrap();
        assert_eq!(structure, Ok(()), "version {version}");
        sqlite_base::part::migrate_part(&connection, &path, Part::Serials, steps).unwrap();
        checked += 1;
    }
    assert!(checked > 3, "{checked} versions");
}

/// A start beside an account command that holds the lock of the accounts waits for it, and only
/// then finishes the publication that a stop cut short. Break: finish the publication before the
/// lock of the accounts, with the command beside it.
#[test]
fn a_start_beside_an_account_command_waits_for_it_then_recovers() {
    let root = tempfile::tempdir().unwrap();
    let _ = damaged_with_a_log(root.path());
    hooks::set(None, Some(Event::MovedFile));
    assert!(opened(root.path()).is_err());
    hooks::set(None, None);
    let marker = root.path().join(sqlite_base::part::MARKER);
    assert!(marker.exists());
    for name in [crate::auth_lock::GATE, crate::auth_lock::FILE] {
        crate::free_lock::await_free(&root.path().join(name));
    }
    let command = match AuthLock::share_now(root.path()).unwrap() {
        crate::auth_lock::Shared::Held(held) => held,
        crate::auth_lock::Shared::Busy => panic!("no restore holds the lock"),
    };
    let (waits, waited) = mpsc::channel();
    let state_root = root.path().to_path_buf();
    let starting = std::thread::spawn(move || {
        open_at_start(&state_root, &mut |waiting| {
            let _ = waits.send(waiting);
        })
        .map(|mut state| state.record_times().unwrap().zones.len())
    });
    assert_eq!(waited.recv_timeout(HANG).unwrap(), Waiting::Accounts);
    assert!(marker.exists(), "the start recovered beside the command");
    drop(command);
    assert_eq!(starting.join().unwrap().unwrap(), 0);
    assert!(!marker.exists());
}

/// An older version of the part that reads whole is migrated, not salvaged: a file with no row of
/// the part keeps its inode, and gains the part. Break: salvage a part that is not at the newest
/// version.
#[test]
fn an_older_part_that_reads_whole_is_migrated() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(FILE);
    // A file with the ledger alone, which every file that a start took holds.
    let made = sqlite_base::part::make(&path).unwrap();
    sqlite_base::part::migrate_part(&made, &path, Part::Control, crate::control::MIGRATIONS)
        .unwrap();
    drop(made);
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).unwrap());
    let found = start(root.path());
    assert_eq!(found.found, TimesFound::Read);
    assert!(found.zones.is_empty());
    drop(found);
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).unwrap()),
        inode
    );
    assert_eq!(beside(root.path()), Vec::<String>::new());
}

/// A damaged part is salvaged only where no connection of this process holds the file: with a
/// connection of the part open, the publication refuses, and the damaged file stays. The control:
/// once the connection closes, the same start salvages. Break: salvage under the connection,
/// whose writes then go to the file aside.
#[test]
fn a_salvage_runs_with_no_connection_of_a_part_open() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let open = start(root.path()).store;
    unchecked(root.path(), "UPDATE times SET off = 2");
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Publish(PublishError::StillOpen { .. })
        ),
        "{refused:?}"
    );
    assert!(!root.path().join("state.sqlite.damaged").exists());
    drop(open);
    assert!(matches!(
        start(root.path()).found,
        TimesFound::Damaged { .. }
    ));
}

/// A `-wal` that holds rows, left with no file, as a crash between two deletes of a file leaves it:
/// the start moves it aside before it makes the new file, so none of its rows comes back. So does
/// a `-journal` with no file. Breaks: make the new file with the side file in place.
#[test]
fn a_side_file_with_no_file_moves_aside_before_the_new_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(FILE);
    let wal = root.path().join(format!("{FILE}-wal"));
    let store = start(root.path()).store;
    store
        .write(
            "a",
            TimesWrite::Whole {
                rows: &[([7; 32], timed(5))],
            },
            &point(1),
        )
        .unwrap();
    let log = std::fs::read(&wal).unwrap();
    assert!(!log.is_empty());
    drop(store);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&wal, &log).unwrap();
    let again = start(root.path());
    assert!(
        matches!(&again.found, TimesFound::Orphans { moved } if moved.len() == 1),
        "{:?}",
        again.found
    );
    assert!(again.zones.is_empty());
    assert!(again.store.read_all().unwrap().is_empty());
    drop(again);

    let root = tempfile::tempdir().unwrap();
    let journal = root.path().join(format!("{FILE}-journal"));
    std::fs::write(&journal, b"a hot journal of another file").unwrap();
    let again = start(root.path());
    assert!(matches!(&again.found, TimesFound::Orphans { moved } if moved.len() == 1));
    assert!(!journal.exists());
    assert_eq!(
        std::fs::read(root.path().join("state.sqlite.damaged-journal")).unwrap(),
        b"a hot journal of another file"
    );
}

/// A file that does not read for a cause outside it, here its permissions, refuses the start with
/// its bytes and moves nothing. A file that is no database refuses too, as a file of another
/// program: only a person knows what it is. Breaks: read every error of the open as damage.
#[test]
fn a_file_that_cannot_be_read_or_is_no_database_stays_in_place() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let path = root.path().join(FILE);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let refused = opened(root.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(refused.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(beside(root.path()), Vec::<String>::new());
    assert_eq!(start(root.path()).found, TimesFound::Read);

    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join(FILE),
        b"no database at all, not even close",
    )
    .unwrap();
    let before = bytes_of(root.path());
    assert!(opened(root.path()).is_err());
    assert_eq!(bytes_of(root.path()), before);
}

/// A file that holds a part that this build does not know, as a later build writes it, refuses
/// the start, and the file stays. Break: salvage it, which drops that part.
#[test]
fn a_part_of_a_later_build_refuses_the_start() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    unchecked(
        root.path(),
        "INSERT INTO schema_parts (part, version) VALUES ('signing_keys', 30)",
    );
    let before = bytes_of(root.path());
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(&refused, StateFileError::PartOfAnotherBuild { part, .. } if part == "signing_keys"),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "{}: it holds the part signing_keys, which this build does not know, so a later \
             build wrote it. Nothing was changed. Start that build again",
            root.path().join(FILE).display()
        )
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// A damaged page that the parts share, here the schema on page 1 after the header, refuses the
/// start. The check of a restore that puts the accounts of its archive in place passes it, and one
/// that keeps the accounts of the node refuses, since they do not read, and the file stays. A file
/// of another program, by its header, refuses the check, and stays as it was. Break: plan a new
/// file over the file of another program.
#[test]
fn a_damaged_schema_refuses_a_start_and_a_restore_makes_the_file_again() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let path = root.path().join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    for byte in &mut bytes[100..4096] {
        *byte = 0x5a;
    }
    std::fs::write(&path, &bytes).unwrap();
    let before = bytes_of(root.path());
    assert!(opened(root.path()).is_err());
    assert_eq!(bytes_of(root.path()), before, "the start");

    let refused = testing::restore_plan(
        &pinned(root.path()),
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(refused.to_string().contains("malformed"), "{refused}");
    let plan = testing::restore_plan(
        &pinned(root.path()),
        true,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap()
    .plan;
    assert!(
        matches!(&plan, StateFilePlan::Replaced { file, .. } if file == &path),
        "{plan:?}"
    );
    assert_eq!(bytes_of(root.path()), before, "the check before the mark");

    let root = tempfile::tempdir().unwrap();
    raw(root.path())
        .execute_batch("PRAGMA application_id = 7; CREATE TABLE notes (note TEXT)")
        .unwrap();
    let before = bytes_of(root.path());
    let refused = testing::restore_plan(
        &pinned(root.path()),
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::NotTheStateFile { problem, .. })
                if problem.contains("Nothing was changed")
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// Bytes of the file changed at seeded places, as a damaged disk leaves them: each start answers,
/// never panics, and gives only rows that pass the checks of their types, or refuses.
#[test]
fn a_start_over_damaged_bytes_never_panics() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    for _ in 0..40 {
        let root = tempfile::tempdir().unwrap();
        written(root.path());
        let path = root.path().join(FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        for _ in 0..8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = usize::try_from(seed % u64::try_from(bytes.len()).unwrap()).unwrap();
            bytes[at] ^= u8::try_from(seed >> 56).unwrap() | 1;
        }
        std::fs::write(&path, bytes).unwrap();
        // A file that reads gives what the checks let through: at most the two zones and three
        // rows written, each a value of its range. A flip inside a value that keeps every rule can
        // change it, as in every SQLite store of this server. A damaged part gives no row, and a
        // damaged header or schema refuses.
        let Ok(mut state) = opened(root.path()) else {
            continue;
        };
        let Some((found, zones)) = state.times.take() else {
            panic!("the step gives the times");
        };
        match found {
            TimesFound::Read => {
                assert!(zones.len() <= 2);
                assert!(zones.values().map(|times| times.rows.len()).sum::<usize>() <= 3);
                for times in zones.values() {
                    for timed in times.rows.values() {
                        assert!(Timed::new(timed.ttl(), timed.switch(), timed.at()).is_some());
                    }
                }
            }
            _ => assert!(zones.is_empty()),
        }
    }
}

/// The names under `root` that start with the name of the folder of a copy.
fn scratch_names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(SCRATCH_PREFIX))
        .collect();
    names.sort();
    names
}

/// The check before the mark of a restore copies the file into a folder of the state root, of mode
/// 0700, with the copy at mode 0600, and the folder goes when it ends. A folder of a copy that a
/// crash left goes at the removal that a run with `--yes` makes before its check, and so does a
/// link at such a name, with the database that it names left as it was. Breaks: make the folder
/// under `TMPDIR` (its parent is not the state root), keep a leftover (it stands after the check),
/// or follow a link at the name of a leftover (the database that it names goes).
#[test]
fn the_copy_of_a_check_is_a_folder_of_the_state_root_and_a_leftover_goes() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let left = root.path().join(format!("{SCRATCH_PREFIX}left"));
    std::fs::create_dir(&left).unwrap();
    std::fs::write(left.join(FILE), b"a copy that a crash left").unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let other = elsewhere.path().join(FILE);
    std::fs::write(&other, b"another database").unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path(),
        root.path().join(format!("{SCRATCH_PREFIX}link")),
    )
    .unwrap();

    let (sent, seen) = mpsc::channel();
    super::restore_check::hooks::look_at_the_copy(move |scratch| {
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let _ = sent.send((
            scratch.parent().map(Path::to_path_buf),
            mode(scratch),
            mode(&scratch.join(FILE)),
        ));
    });
    let held = pinned(root.path());
    restore_leftovers_removed(&held).unwrap();
    let planned =
        testing::restore_plan(&held, false, crate::state_file::RestoreWitness::Kept).unwrap();
    assert_eq!(
        planned.plan,
        StateFilePlan::Renewed {
            file: root.path().join(FILE)
        }
    );
    let (parent, folder, copy) = seen.try_recv().expect("the check made a copy");
    assert_eq!(parent.as_deref(), Some(root.path()));
    assert_eq!((folder, copy), (0o700, 0o600));
    assert_eq!(scratch_names(root.path()), Vec::<String>::new());
    assert_eq!(std::fs::read(&other).unwrap(), b"another database");
}

/// A `-journal` that a stop left hot beside the file is copied with it, so the check of the copy
/// meets the journal that waits for its recovery and refuses with the words of a start, and the
/// file and its journal stay as they were. The control: the file read alone is not that file: it
/// holds the rows of the transaction that the journal undoes, or it does not read at all, as a page
/// of the part `auth` that the transaction overwrote shows. Break: copy the file alone (the check
/// meets the part of a later build that the journal undoes, or a malformed file, and not the
/// journal).
#[test]
fn a_hot_journal_is_copied_with_the_file() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let file = root.path().join(FILE);
    let journal = root.path().join(format!("{FILE}-journal"));
    let held = {
        let raw = Connection::open(&file).unwrap();
        raw.execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA cache_size = 1; BEGIN IMMEDIATE; \
             INSERT INTO schema_parts (part, version) VALUES ('signing_keys', 30); \
             CREATE TABLE filler (blob BLOB); \
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) \
             INSERT INTO filler SELECT randomblob(1000) FROM n;",
        )
        .unwrap();
        // The file and the hot journal as a stop leaves them, before the rollback undoes them.
        let held = (
            std::fs::read(&file).unwrap(),
            std::fs::read(&journal).unwrap(),
        );
        raw.execute_batch("ROLLBACK").unwrap();
        held
    };
    std::fs::write(&file, &held.0).unwrap();
    std::fs::write(&journal, &held.1).unwrap();
    let before = bytes_of(root.path());

    let alone = tempfile::tempdir().unwrap();
    std::fs::write(alone.path().join(FILE), &held.0).unwrap();
    let connection = Connection::open(alone.path().join(FILE)).unwrap();
    let parts: rusqlite::Result<Vec<String>> = connection
        .prepare("SELECT part FROM schema_parts ORDER BY part")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        });
    match &parts {
        Ok(parts) => assert!(parts.contains(&String::from("query_log")), "{parts:?}"),
        Err(error) => assert!(error.to_string().contains("malformed"), "{error}"),
    }
    drop(connection);

    let refused = testing::restore_plan(
        &pinned(root.path()),
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::Unopenable { path, problem })
                if path == &file && problem.contains("waits for the recovery that a writer runs")
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
    assert_eq!(scratch_names(root.path()), Vec::<String>::new());
}

/// A state root that this user cannot write refuses the check before the mark of a restore, with
/// words that say that the restore makes its new state file in it, and no byte of the root changes.
/// A user that is root writes any directory, so the test does not run as root. Break: give the
/// root the words of a file that the restore moves aside.
#[test]
fn a_state_root_that_this_user_cannot_write_refuses_with_its_own_words() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let held = pinned(root.path());
    let before = bytes_of(root.path());
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let refused = testing::restore_plan(&held, false, crate::state_file::RestoreWitness::Kept);
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let refused = refused.unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::Unopenable { path, problem })
                if path == root.path()
                    && problem == "this user cannot make a file in it, and the restore makes its \
                                   new state file in it. Nothing was changed"
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// A publication of a start that waits, with its new file at mode 0400, refuses the check before
/// the mark of a restore, with words that say that the finish of that publication puts the file at
/// the name of the state file, and no byte of the root changes. A user that is root writes any
/// file, so the test does not run as root. Break: give the waiting file the words of a file that
/// the restore moves aside.
#[test]
fn a_waiting_new_file_that_this_user_cannot_write_refuses_with_its_own_words() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let _ = damaged_with_a_log(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    assert!(opened(root.path()).is_err());
    hooks::set(None, None);
    let new = root.path().join(crate::publish::NEW_FILE);
    assert!(new.exists());
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o400)).unwrap();
    let held = pinned(root.path());
    let before = bytes_of(root.path());
    let refused = testing::restore_plan(&held, false, crate::state_file::RestoreWitness::Kept);
    let refused = refused.unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::Unopenable { path, problem })
                if *path == new
                    && problem.starts_with("this user cannot write it: its mode is 0400")
                    && problem.ends_with(
                        ", and the finish of the publication that waits puts it at the name of \
                         the state file. Nothing was changed"
                    )
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// A state root swapped for a link to another root after the restore held it open: the check
/// before the mark and the removal of the folders of a copy that a stop left refuse, and the other
/// root keeps its file, its bytes and the folder of a copy that stands in it. Breaks: drop both
/// looks at the path in the check, the one before the read of a marker and the one before the copy
/// (it copies the other file). Or drop the look in the removal (it deletes the folder in the other
/// root). The check keeps two looks, so one of them alone dropped still refuses.
#[test]
fn a_check_and_a_removal_refuse_a_state_root_swapped_for_a_link() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("root");
    let other = parent.path().join("other");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&other).unwrap();
    written(&root);
    written(&other);
    std::fs::create_dir(other.join(format!("{SCRATCH_PREFIX}x"))).unwrap();
    let before = (bytes_of(&other), scratch_names(&other));

    let held_open = pinned(&root);
    let moved = parent.path().join("moved");
    std::fs::rename(&root, &moved).unwrap();
    std::os::unix::fs::symlink(&other, &root).unwrap();

    let refused = testing::restore_plan(&held_open, false, crate::state_file::RestoreWitness::Kept)
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("is no longer the state root that the restore opened"),
        "{refused}"
    );
    assert_eq!((bytes_of(&other), scratch_names(&other)), before);

    let refused = restore_leftovers_removed(&held_open).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("is no longer the state root that the restore opened"),
        "{refused}"
    );
    assert_eq!((bytes_of(&other), scratch_names(&other)), before);
}

/// A start that meets the marker of a restore, which no code of this build finishes, refuses with
/// words that say a later build began it and how to go on, never to run the same restore again.
/// Break: refuse with the words of the publication.
#[test]
fn a_start_that_meets_the_marker_of_a_restore_says_what_to_do() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    std::fs::copy(
        root.path().join(FILE),
        root.path().join(crate::publish::RESTORE_FILE),
    )
    .unwrap();
    let held = AuthLock::take_waiting(root.path(), || {}).unwrap();
    hooks::set(None, Some(Event::MovedFile));
    let kind = Kind::Restore(crate::publish::Restored {
        fingerprint: String::from("0123abcd"),
        selection: Vec::new(),
    });
    publish::publish(root.path(), kind, &held).unwrap_err();
    drop(held);
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(refused, StateFileError::RestoreBegun { .. }),
        "{refused:?}"
    );
    let words = refused.to_string();
    assert!(
        words.contains("a later build began a restore here")
            && !words.contains("Run the same restore again"),
        "{words}"
    );
}

/// Each name, its bytes and its mode under `root`, a folder of a check left by a stop included.
fn names_bytes_and_modes(root: &Path) -> Vec<(String, Vec<u8>, u32)> {
    use std::os::unix::fs::PermissionsExt as _;
    fn walk(root: &Path, at: &Path, into: &mut Vec<(String, Vec<u8>, u32)>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            let found = std::fs::symlink_metadata(&path).unwrap();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            let mode = found.permissions().mode() & 0o7777;
            if found.is_dir() {
                into.push((name, Vec::new(), mode));
                walk(root, &path, into);
            } else {
                into.push((name, std::fs::read(&path).unwrap_or_default(), mode));
            }
        }
    }
    let mut all = Vec::new();
    walk(root, root, &mut all);
    all.sort();
    all
}

/// The preview of the dry run of a restore over `root`, with the staging directory `staging`: what
/// it read of the witness, decided as a node with no copy of an archive decides.
fn previewed(root: &Path, staging: &Path, marked: bool) -> crate::witness::WitnessHere {
    let decide = |here: &crate::witness::WitnessHere| match here {
        crate::witness::WitnessHere::Store { .. } => RestoreWitness::Kept,
        crate::witness::WitnessHere::Lost { .. } => RestoreWitness::Lost {
            at: UnixSeconds::new(1),
        },
        crate::witness::WitnessHere::Absent => RestoreWitness::Unmade,
    };
    restore_preview(&pinned(root), false, staging, marked, &decide)
        .unwrap()
        .1
}

/// The dry run changes no name, byte or mode of the state root: a clean file at 0640 in
/// write-ahead logging with no side file, a file beside a `-wal` with frames and a `-shm`, a
/// publication that waits, and a folder of a check that an earlier stop left, which stands after
/// the dry run, and which the run removes. It reads the part of the node from its copy alone.
/// Breaks: run the look on the file of the node (its mode becomes 0600 and side files appear).
/// Remove the folders that a stop left in the dry run (the folder goes).
#[test]
fn the_dry_run_changes_no_name_byte_or_mode_of_the_state_root() {
    use std::os::unix::fs::PermissionsExt as _;
    for case in ["clean", "log", "pending", "leftover"] {
        let root = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::witness(root.path()).unwrap();
        store
            .record(&[crate::witness::WitnessWrite::Serve(a_row())])
            .unwrap();
        drop(store);
        let file = root.path().join(FILE);
        let held = match case {
            "clean" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
                None
            }
            "log" => {
                let connection = Connection::open(&file).unwrap();
                connection
                    .execute_batch(
                        "PRAGMA wal_autocheckpoint = 0; UPDATE witness SET served_at = 9",
                    )
                    .unwrap();
                Some(connection)
            }
            "pending" => {
                let _ = damaged_with_a_log(root.path());
                hooks::set(None, Some(Event::MovedFile));
                assert!(opened(root.path()).is_err());
                hooks::set(None, None);
                None
            }
            _ => {
                let left = root.path().join(format!("{SCRATCH_PREFIX}left"));
                std::fs::create_dir(&left).unwrap();
                std::fs::write(left.join(FILE), b"a copy that a stop left").unwrap();
                None
            }
        };
        let before = names_bytes_and_modes(root.path());
        let staging = tempfile::tempdir().unwrap();
        let here = previewed(root.path(), staging.path(), true);
        drop(here);
        assert_eq!(
            names_bytes_and_modes(root.path()),
            before,
            "{case}: the dry run changed the state root"
        );
        drop(held);
        if case == "leftover" {
            restore_leftovers_removed(&pinned(root.path())).unwrap();
            assert_eq!(
                scratch_names(root.path()),
                Vec::<String>::new(),
                "the run removes it"
            );
        }
    }
}

/// With no state file, the dry run sorts the node by the names alone, before any copy, as the run
/// reads it: each side file alone, with the mark and with none, is a lost witness. No file and no
/// side file is a lost witness beside the mark, and none without it. Break: sort only after the
/// copy, and a lone side file reads as none where the run reads it lost.
#[test]
fn with_no_file_the_dry_run_reads_the_side_files_as_the_run_does() {
    for side in [None, Some("-wal"), Some("-shm"), Some("-journal")] {
        for marked in [true, false] {
            let root = tempfile::tempdir().unwrap();
            // The ledger whose mark the restore goes by, of a state file of its own: the root of
            // the restore holds no state file.
            let ledger = tempfile::tempdir().unwrap();
            let control = crate::state_file::testing::control(ledger.path()).unwrap();
            if marked {
                control.mark_witness_since(UnixSeconds::new(1)).unwrap();
            }
            if let Some(side) = side {
                std::fs::write(root.path().join(format!("{FILE}{side}")), b"a side file").unwrap();
            }
            let staging = tempfile::tempdir().unwrap();
            let dry = previewed(root.path(), staging.path(), marked);
            let run =
                crate::witness::SerialWitness::read_at_restore(root.path(), &control).unwrap();
            let lost = side.is_some() || marked;
            for (what, here) in [("dry run", &dry), ("run", &run)] {
                assert_eq!(
                    matches!(here, crate::witness::WitnessHere::Lost { .. }),
                    lost,
                    "{what} {side:?} marked {marked}: {here:?}"
                );
                assert_eq!(
                    matches!(here, crate::witness::WitnessHere::Absent),
                    !lost,
                    "{what} {side:?} marked {marked}: {here:?}"
                );
            }
            assert!(
                std::fs::read_dir(staging.path()).unwrap().next().is_none(),
                "{side:?}: no copy was made"
            );
        }
    }
}

/// The dry run copies the part `serials` alone into the staging directory, and no table of `auth`:
/// the copy holds the tables of the witness and none of the accounts. Break: copy the whole file.
#[test]
fn the_dry_run_copies_no_table_of_the_accounts() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::witness(root.path()).unwrap();
    store
        .record(&[crate::witness::WitnessWrite::Serve(a_row())])
        .unwrap();
    drop(store);
    drop(crate::state_file::testing::command_store(root.path()).unwrap());
    let staging = tempfile::tempdir().unwrap();
    let here = previewed(root.path(), staging.path(), true);
    let crate::witness::WitnessHere::Store { rows, .. } = &here else {
        panic!("{here:?}");
    };
    assert_eq!(rows.rows.len(), 1);
    drop(here);
    let copy = staging.path().join(HERE_FOLDER).join(FILE);
    let tables: Vec<String> = Connection::open(&copy)
        .unwrap()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(tables.contains(&String::from("witness")), "{tables:?}");
    for table in Part::Auth.tables() {
        assert!(
            !tables.contains(&(*table).to_string()),
            "{table}: {tables:?}"
        );
    }
}

/// A served row of `home.arpa.` at F and W 40.
fn a_row() -> crate::witness::WitnessRow {
    crate::witness::WitnessRow {
        apex: b"\x04home\x04arpa\x00".to_vec(),
        first: dns_proto::Serial::new(40),
        serial: dns_proto::Serial::new(40),
        digest: Some([7; 32]),
        digest_version: 1,
        state: crate::witness::WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(1),
        max_expire: Some(604_800),
        spent_at: None,
    }
}

/// Two plans of the empty are the same act where they do the same to the same file: the words of a
/// problem and the time of a mark play no part, and the kind of act, the file, whether a salvage
/// is of the witness, and the kind of decision for a new file with the accounts of the archive do.
/// Breaks: compare the words of the problem, and the first case fails. Ignore `of_witness`, and the
/// second does.
#[test]
fn two_plans_are_the_same_act_with_no_regard_to_the_words_of_a_problem() {
    let file = PathBuf::from("/state/state.sqlite");
    let salvage = |problem: &str, of_witness| StateFilePlan::Salvage {
        file: file.clone(),
        problem: String::from(problem),
        of_witness,
    };
    let lost = |at| StateFilePlan::Replaced {
        file: file.clone(),
        witness: RestoreWitness::Lost {
            at: tadoru_core::UnixSeconds::new(at),
        },
    };
    assert!(salvage("page 3 of state.sqlite.new", false).same_act(&salvage("page 3", false)));
    assert!(!salvage("page 3", true).same_act(&salvage("page 3", false)));
    assert!(lost(1).same_act(&lost(2)));
    assert!(!lost(1).same_act(&StateFilePlan::Replaced {
        file: file.clone(),
        witness: RestoreWitness::Kept,
    }));
    let in_place = |path: &str| StateFilePlan::Renewed {
        file: PathBuf::from(path),
    };
    assert!(in_place("/state/state.sqlite").same_act(&in_place("/state/state.sqlite")));
    assert!(!in_place("/state/state.sqlite").same_act(&in_place("/other/state.sqlite")));
    assert!(!in_place("/state/state.sqlite").same_act(&salvage("page 3", false)));
    assert!(StateFilePlan::NoFile.same_act(&StateFilePlan::NoFile));
    assert!(!StateFilePlan::NoFile.same_act(&in_place("/state/state.sqlite")));
}

/// Each open of the state file with a writer in the code of this crate, through `open_administrator`
/// or `open_part` of `sqlite_base::part`, with or without its path, counts itself first. A test that
/// holds a refusal to come before any such open then sees each. The tests open the file as they
/// need, so a file whose path below `src` names a test is not scanned. Breaks: drop the count
/// before one of them; scan for `open_administrator` alone; filter on the whole path, which fails
/// in a checkout below a directory that names a test.
#[test]
fn each_writer_open_of_this_crate_counts_itself() {
    fn files(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    /// Whether `line` calls one of the two opens, with or without a path before the name.
    fn opens(line: &str) -> bool {
        ["open_administrator(", "open_part("].iter().any(|name| {
            line.match_indices(name).any(|(at, _)| {
                !line[..at].ends_with("fn ")
                    && !line[..at]
                        .chars()
                        .next_back()
                        .is_some_and(|before| before.is_alphanumeric() || before == '_')
            })
        })
    }
    assert!(opens("    let c = part::open_administrator(root)?;"));
    assert!(opens(
        "    let c = sqlite_base::part::open_part(root, Part::Auth,"
    ));
    assert!(opens("    let c = open_part(root, Part::Auth,"));
    assert!(!opens(
        "    match part::open_part_read_only(root, part, steps) {"
    ));
    assert!(!opens("pub fn open_part(root: &Path) -> Connection {"));

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    files(&src, &mut found);
    let mut counted_opens = 0_usize;
    for path in found {
        let below = path.strip_prefix(&src).unwrap();
        if below.to_string_lossy().contains("test") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !opens(line) {
                continue;
            }
            counted_opens = counted_opens.saturating_add(1);
            let counted = lines[at.saturating_sub(2)..at].iter().any(|before| {
                matches!(
                    before.trim(),
                    "super::hooks::count_a_writer_open();"
                        | "crate::state_file::hooks::count_a_writer_open();"
                )
            });
            assert!(
                counted,
                "src/{}:{}: an open with a writer that does not count itself",
                below.display(),
                at + 1
            );
        }
    }
    assert!(
        counted_opens >= 6,
        "the scan found {counted_opens} opens with a writer"
    );
}
