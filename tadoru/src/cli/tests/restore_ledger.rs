//! The stamps of the prune of the ledger across a restore (ADR-166 point 8; task L2d5b of
//! `10-dynamic-updates-later.md`, section 3 of plan 3). Whatever the archive holds, the next
//! process stamps the rows with no stamp, caps the stamps past its frame time, and deletes no row
//! in its first 7 days and 1 hour. The batch is the store's, with a frame of the test, as the
//! ledger arm of config runs it.

use std::time::{Duration, Instant};

use super::restore_era::{archive_with_no_ledger, the_mark_refuses};
use super::*;

/// The wall time of the frame of the process after a restore.
const WALL: i64 = 1_800_000_000;
/// 7 days and 1 hour, written out.
const HOLD: u64 = 608_400;
const ORIGINS: [&str; 3] = ["dynamic-update", "acme", "aging"];

/// One finished row of each origin of the prune, tagged `tag`, with the stamp `stamp`.
fn rows(root: &Path, tag: &str, stamp: Option<i64>) {
    let control = state::ControlStore::open(root).unwrap();
    let connection = control.lock_for_tests();
    let stamp = stamp.map_or_else(|| String::from("NULL"), |stamp| stamp.to_string());
    for origin in ORIGINS {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                 VALUES ('{origin}:{tag}', '{origin}', 'a change', 'failed', 1, 1);
                 UPDATE commands SET kept_from = {stamp} WHERE id = '{origin}:{tag}';"
            ))
            .unwrap();
    }
}

/// The stamp of each row of `tag`, or `None` for a row that is gone.
fn stamps(root: &Path, tag: &str) -> Vec<Option<Option<i64>>> {
    stamps_in(&state::ControlStore::open(root).unwrap(), tag)
}

/// [`stamps`] through `control`, which may be a store that reads alone.
fn stamps_in(control: &state::ControlStore, tag: &str) -> Vec<Option<Option<i64>>> {
    let connection = control.lock_for_tests();
    ORIGINS
        .iter()
        .map(|origin| {
            let id = format!("{origin}:{tag}");
            let found: i64 = connection
                .query_row(
                    "SELECT count(*) FROM commands WHERE id = ?1",
                    [&id],
                    |row| row.get(0),
                )
                .unwrap();
            (found == 1).then(|| {
                connection
                    .query_row(
                        "SELECT kept_from FROM commands WHERE id = ?1",
                        [&id],
                        |row| row.get(0),
                    )
                    .unwrap()
            })
        })
        .collect()
}

/// The first process after a restore: a batch at its start, which sets nothing gone, then a batch
/// a second before the end of its hold, with every row of `tags` still there, then one a second
/// past it, which takes every row of `tags`. The counts of the first batch.
fn first_process(root: &Path, tags: &[&str]) -> state::LedgerCounts {
    let control = state::ControlStore::open(root).unwrap();
    let start = Instant::now();
    let frame = state::LedgerFrame {
        wall: WALL,
        at: start,
    };
    let first = control.ledger_batch(frame, &|| start).unwrap();
    assert_eq!(first.deleted, 0, "the hold");
    let held = start + Duration::from_secs(HOLD - 1);
    assert_eq!(control.ledger_batch(frame, &|| held).unwrap().deleted, 0);
    for tag in tags {
        assert!(stamps(root, tag).iter().all(Option::is_some), "{tag}");
    }
    let past = start + Duration::from_secs(HOLD + 1);
    let deleted = control.ledger_batch(frame, &|| past).unwrap().deleted;
    assert_eq!(deleted, 3 * tags.len());
    for tag in tags {
        assert_eq!(stamps(root, tag), [None, None, None], "{tag}");
    }
    first
}

/// The version of the ledger under `state_root`, read through a connection that reads alone and
/// runs no migration, so the read leaves the version as it found it (review L2TF-002).
fn version_of(state_root: &Path) -> u32 {
    state::control::testing::version_read_only(state_root).unwrap()
}

/// An archive of the generations of `roots` whose ledger an older build wrote, with its first
/// `version` migrations: the commands of the ledger here, and one finished row of each origin of
/// the prune, tagged `old`, with the stamp `stamp` where the version has the column. A backup by
/// this build would migrate the ledger, so the test writes the archive from a copy, as the test of
/// migrations 11 and 12 in `restore_era.rs` does, and checks it at `version` once staged (review
/// L2T-001).
fn archive_at(dir: &Path, roots: &Roots, version: usize, stamp: Option<i64>) -> PathBuf {
    let root = &roots.state.path;
    let carried = root.join("carried");
    std::fs::create_dir_all(&carried).unwrap();
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(root.join("generations"))
        .arg(carried.join("generations"))
        .status()
        .unwrap();
    assert!(copied.success());
    let old = state::control::testing::open_through(&carried, version).unwrap();
    old.execute_batch(&format!(
        "ATTACH DATABASE '{here}' AS here;
         INSERT INTO main.commands ({columns}) SELECT {columns} FROM here.commands;
         DETACH DATABASE here;",
        here = root.join(state::control::FILE).display(),
        columns = "id, revision, origin, actor, summary, state, problem, generation, \
                   received_at, finished_at",
    ))
    .unwrap();
    for origin in ORIGINS {
        old.execute_batch(&format!(
            "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
             VALUES ('{origin}:old', '{origin}', 'a change', 'failed', 1, 1)"
        ))
        .unwrap();
    }
    if let Some(stamp) = stamp {
        old.execute_batch(&format!(
            "UPDATE commands SET kept_from = {stamp} WHERE id GLOB '*:old'"
        ))
        .unwrap();
    }
    drop(old);
    let archive = dir.join(format!("at-{version}.tar.gz"));
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: carried.clone(),
        telemetry: false,
        passphrase: None,
        revision: 1,
        version: String::from("0.1.0"),
    };
    state::backup::write(&what, &archive).unwrap();
    std::fs::remove_dir_all(&carried).unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let at = version_of(&staged.directory.path().join("state"));
    assert_eq!(
        at,
        u32::try_from(version).unwrap(),
        "the archive is at {version}"
    );
    archive
}

/// Archives whose ledger an older build wrote, at 13 with no stamps and at 14 with stamps 100
/// days ahead: the restore migrates each to 15 before it puts it in place, its rows come in as the
/// archive holds them, and the first process stamps or caps them at its frame time and keeps them
/// through its hold (review L2T-001). A stop right after `control.sqlite` is in place, before the
/// restore opens it, shows the file that the restore installed, read by a store that migrates
/// nothing (review L2TF-001). Breaks: a migration 14 that stamps the rows of an old archive, and
/// a restore that puts the staged ledger in place without migrating it.
#[test]
fn archives_before_15_come_in_as_they_were() {
    use state::backup::stops::{Side, stop_at};
    for (version, stamp) in [(13, None), (14, Some(WALL + 100 * 86_400))] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let archive = archive_at(dir.path(), &roots, version, stamp);
        stop_at(Some((PathBuf::from(state::control::FILE), Side::After)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        stop_at(None);
        assert!(stopped.unwrap_err().contains("a test stopped the restore"));
        let installed = state::ControlStore::open_read_only(root)
            .unwrap_or_else(|error| panic!("the ledger in place is at 15 ({version}): {error}"));
        assert_eq!(stamps_in(&installed, "old"), [Some(stamp); 3], "{version}");
        drop(installed);
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(version_of(root), 15, "{version}");
        assert_eq!(stamps(root, "old"), [Some(stamp); 3], "{version}");
        let first = first_process(root, &["old"]);
        let expected = if stamp.is_some() { (0, 3) } else { (3, 0) };
        assert_eq!((first.stamped, first.capped), expected, "{version}");
    }
}

/// An archive of this build with stamps of another frame: stamps far in the past stay through
/// the hold, and stamps far in the future come down to the frame time at the first batch.
#[test]
fn an_archive_with_stamps_of_another_frame_is_held_and_capped() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    rows(root, "past", Some(0));
    rows(root, "future", Some(WALL + 100 * 86_400));
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let first = first_process(root, &["past", "future"]);
    assert_eq!((first.stamped, first.capped), (0, 3));
}

/// An archive with no ledger keeps the ledger here with its stamps, and the hold of the next
/// process covers them.
#[test]
fn an_archive_with_no_ledger_keeps_the_stamps_here() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = dir.path().join("generations.tar.gz");
    archive_with_no_ledger(&roots, &archive);
    rows(root, "here", Some(5));
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(stamps(root, "here"), [Some(Some(5)); 3]);
    first_process(root, &["here"]);
}

/// A restore that stops right before or right after `control.sqlite` is in place: the mark stands,
/// and the ledger in place holds the stamps here or those of the archive. A rerun of the same
/// archive finishes, and the first process holds and caps the archive's stamps.
#[test]
fn a_restore_that_stops_at_the_ledger_leaves_stamps_the_next_process_holds() {
    use state::backup::stops::{Side, stop_at};
    for side in [Side::Before, Side::After] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        rows(root, "archived", Some(WALL + 100 * 86_400));
        let archive = dir.path().join("a.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        state::ControlStore::open(root)
            .unwrap()
            .lock_for_tests()
            .execute(
                "UPDATE commands SET kept_from = 7 WHERE kept_from IS NOT NULL",
                [],
            )
            .unwrap();
        stop_at(Some((PathBuf::from(state::control::FILE), side)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        stop_at(None);
        assert!(stopped.unwrap_err().contains("a test stopped the restore"));
        the_mark_refuses(&roots, dir.path());
        let in_place = match side {
            Side::Before => Some(Some(7)),
            Side::After => Some(Some(WALL + 100 * 86_400)),
        };
        assert_eq!(stamps(root, "archived"), [in_place; 3], "{side:?}");
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(root));
        let first = first_process(root, &["archived"]);
        assert_eq!(first.capped, 3, "{side:?}");
    }
}
