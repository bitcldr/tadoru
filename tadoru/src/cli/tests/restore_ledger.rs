//! The stamps of the prune of the ledger across a restore. Whatever the archive holds, the next
//! process stamps the rows with no stamp, caps the stamps past its frame time, and deletes no row
//! in its first 7 days and 1 hour. The batch is the store's, with a frame of the test, as the
//! ledger arm of config runs it.

#[cfg(debug_assertions)]
use std::time::{Duration, Instant};
#[cfg(debug_assertions)]
use tadoru_core::UnixSeconds;

#[cfg(debug_assertions)]
use super::restore_era::archive_with_no_ledger;
#[cfg(debug_assertions)]
use super::restore_era::the_mark_refuses;
#[cfg(debug_assertions)]
use super::*;
#[cfg(debug_assertions)]
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::restore;

/// The wall time of the frame of the process after a restore.
const WALL: i64 = 1_800_000_000;
/// 7 days and 1 hour, written out.
const HOLD: u64 = 608_400;
const ORIGINS: [&str; 3] = ["dynamic-update", "acme", "aging"];

/// One finished row of each origin of the prune, tagged `tag`, with the stamp `stamp`.
#[cfg(debug_assertions)]
pub(super) fn rows(root: &Path, tag: &str, stamp: Option<i64>) {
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
#[cfg(debug_assertions)]
pub(super) fn stamps(root: &Path, tag: &str) -> Vec<Option<Option<i64>>> {
    stamps_in(&state::ControlStore::open(root).unwrap(), tag)
}

/// [`stamps`] through `control`, which may be a store that reads alone.
#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
fn first_process(root: &Path, tags: &[&str]) -> state::LedgerCounts {
    let control = state::ControlStore::open(root).unwrap();
    let start = Instant::now();
    let frame = state::LedgerFrame {
        wall: UnixSeconds::new(WALL),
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
/// runs no migration, so the read leaves the version as it found it.
#[cfg(debug_assertions)]
fn version_of(state_root: &Path) -> u32 {
    state::testing::ledger_version_read_only(state_root).unwrap()
}

/// An archive of the generations of `roots` whose ledger an older build wrote, with its first
/// `version` migrations: the commands of the ledger here, and one finished row of each origin of
/// the prune, tagged `old`, with the stamp `stamp` where the version has the column, then the SQL
/// `more` on that ledger. A backup by this build would migrate the ledger, so the test writes the
/// archive from a copy, as the test of migrations 11 and 12 in `restore_era.rs` does, and checks it
/// at `version` once staged.
#[cfg(debug_assertions)]
fn archive_at(
    dir: &Path,
    roots: &Roots,
    version: usize,
    stamp: Option<i64>,
    more: &str,
) -> PathBuf {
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
        here = root.join(state::STATE_FILE).display(),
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
    old.execute_batch(more).unwrap();
    drop(old);
    let archive = dir.join(format!("at-{version}.tar.gz"));
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: carried.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();
    std::fs::remove_dir_all(&carried).unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let at: u32 = rusqlite::Connection::open_with_flags(
        staged.ledger().expect("the archive carries a ledger"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row(
        "SELECT version FROM schema_parts WHERE part = 'control'",
        [],
        |row| row.get(0),
    )
    .unwrap();
    assert_eq!(
        at,
        u32::try_from(version).unwrap(),
        "the archive is at {version}"
    );
    archive
}

/// Archives whose ledger an older build wrote, at 12 and 13 with no stamps and at 14 with stamps
/// 100 days ahead: the restore migrates each to the newest version, 18, before it puts it in place,
/// its rows come in as the archive holds them, and the first process stamps or caps them at its
/// frame time and keeps them through its hold. A stop at the last act of the publication, once the
/// build with the ledger of the archive is in place and before the restore opens it, shows the
/// ledger that the restore installed, read by a store that migrates nothing. Breaks: a migration 14
/// that stamps the rows of an old archive, and a restore that puts the staged ledger in place
/// without migrating it.
#[cfg(debug_assertions)]
#[test]
fn archives_before_15_come_in_as_they_were() {
    for (version, stamp) in [(12, None), (13, None), (14, Some(WALL + 100 * 86_400))] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let archive = archive_at(dir.path(), &roots, version, stamp, "");
        state::publish::stop_after_act(state::publish::ACTS_OF_A_PUBLICATION - 1);
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        assert!(
            stopped
                .unwrap_err()
                .contains("the test stops the publication here")
        );
        let installed = state::ControlStore::open_read_only(root)
            .unwrap_or_else(|error| panic!("the ledger in place is at 34 ({version}): {error}"));
        assert_eq!(stamps_in(&installed, "old"), [Some(stamp); 3], "{version}");
        drop(installed);
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(version_of(root), 34, "{version}");
        assert_eq!(stamps(root, "old"), [Some(stamp); 3], "{version}");
        let first = first_process(root, &["old"]);
        let expected = if stamp.is_some() { (0, 3) } else { (3, 0) };
        assert_eq!((first.stamped, first.capped), expected, "{version}");
    }
}

/// An archive of this build with stamps of another frame: stamps far in the past stay through
/// the hold, and stamps far in the future come down to the frame time at the first batch.
#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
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

/// A restore that stops right before its publication, or at its last act once the build with the
/// ledger of the archive is in place: the mark stands, and the ledger in place holds the stamps
/// here or those of the archive. A rerun of the same archive finishes, and the first process holds
/// and caps the archive's stamps.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_stops_at_the_ledger_leaves_stamps_the_next_process_holds() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    for placed in [false, true] {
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
        let (stop, in_place) = match placed {
            true => {
                state::publish::stop_after_act(state::publish::ACTS_OF_A_PUBLICATION - 1);
                (
                    "the test stops the publication here",
                    Some(Some(WALL + 100 * 86_400)),
                )
            }
            false => {
                RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication")));
                ("a test stopped the restore", Some(Some(7)))
            }
        };
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(stop), "{placed}");
        the_mark_refuses(&roots, dir.path());
        assert_eq!(stamps(root, "archived"), [in_place; 3], "{placed}");
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(root));
        let first = first_process(root, &["archived"]);
        assert_eq!(first.capped, 3, "{placed}");
    }
}

/// The rows of an old ledger, in the SQL of migration 12: 1,500 updates that finished, an ACME add
/// that no removal let go, an add that its removal let go, with that removal, and a sweep of aging
/// that made a revision, which the prune never takes.
#[cfg(debug_assertions)]
const AT_12: &str = "
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500)
    INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
      SELECT printf('dynamic-update:u%04d', i), 'dynamic-update', 'an update', 'activated', 1, 1
        FROM n;
    INSERT INTO commands (id, origin, summary, state, received_at, finished_at) VALUES
      ('acme:held', 'acme', 'an add', 'activated', 1, 1),
      ('acme:let-go', 'acme', 'an add', 'activated', 1, 1),
      ('acme:removal', 'acme', 'a removal', 'activated', 2, 2);
    INSERT INTO commands (id, revision, origin, summary, state, received_at, finished_at) VALUES
      ('aging:revised', 900, 'aging', 'a sweep with a revision', 'activated', 1, 1);
    INSERT INTO acme_records (command, action, digest, removes, held, zone, owner, value) VALUES
      ('acme:held', 'add', zeroblob(32), NULL, 1, 'example-test',
       '_acme-challenge.example.test.', 'held'),
      ('acme:let-go', 'add', x'0101010101010101010101010101010101010101010101010101010101010101', NULL, 0, 'example-test',
       '_acme-challenge.example.test.', 'gone'),
      ('acme:removal', 'remove', x'0101010101010101010101010101010101010101010101010101010101010101', 'acme:let-go', 0, 'example-test',
       '_acme-challenge.example.test.', 'gone');
";

/// A count of the ledger under `root` by the condition `condition`.
#[cfg(debug_assertions)]
fn count(root: &Path, condition: &str) -> i64 {
    let control = state::ControlStore::open(root).unwrap();
    let connection = control.lock_for_tests();
    connection
        .query_row(
            &format!("SELECT count(*) FROM commands WHERE {condition}"),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// The rows that the ledger batches of `rounds` deleted and stamped, summed over its events, and
/// the phase of the start hold of each of those events.
#[cfg(debug_assertions)]
fn ledger_of(
    rounds: &config::command::Rounds,
) -> (usize, usize, Vec<Option<config::command::HoldPhase>>) {
    rounds
        .events
        .iter()
        .filter(|event| event.kind == config::command::PruneKind::Ledger)
        .fold(
            (0, 0, Vec::new()),
            |(deleted, stamped, mut phases), event| {
                phases.push(event.marked.hold);
                (
                    deleted + event.outcome.clone().unwrap(),
                    stamped + event.marked.stamped,
                    phases,
                )
            },
        )
}

/// An archive whose ledger a build of migration 12 wrote, with old updates, a held add, an add that
/// its removal let go with that removal, a sweep of aging with a revision, and the commands of the
/// adoption. The restore migrates it to the newest version, 18. The start recovers, then runs one
/// batch, which stamps 1,000 rows and deletes none. The next tick stamps the rest. Each batch is in
/// the start hold until it ends, and past it each is open. Then the ticks take the old rows, and
/// the held add and the commands with a revision stay, the sweep of aging among them. Breaks: the
/// cap of 1,000 rows of a batch, a held add taken, a hold that is never in force, and a prune that
/// takes a command with a revision.
#[cfg(debug_assertions)]
#[test]
fn an_archive_at_12_comes_in_and_the_ticks_take_its_old_rows_after_the_hold() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = archive_at(dir.path(), &roots, 12, None, AT_12);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(version_of(root), 34);
    let revisions = count(root, "revision IS NOT NULL");
    assert!(revisions > 1, "the adoption and the sweep with a revision");
    let prune = "revision IS NULL AND origin IN ('dynamic-update', 'acme', 'aging')";
    assert_eq!(
        count(root, prune),
        1_506,
        "1,500 updates, 3 of ACME and 3 old"
    );

    let manager = ConfigManager::open(&roots).unwrap();
    manager.recover(UnixSeconds::new(WALL)).unwrap();
    let start = Instant::now();
    let at = |seconds: u64| start + Duration::from_secs(seconds);
    let tick = |seconds: u64| {
        let wall = WALL + i64::try_from(seconds).unwrap();
        manager.prune_rounds(&|| UnixSeconds::new(wall), &|| false, &|| at(seconds), 0)
    };
    use config::command::HoldPhase::{Held, Open};
    assert_eq!(
        ledger_of(&manager.prune_at_start(&|| UnixSeconds::new(WALL))),
        (0, 1_000, vec![Some(Held)])
    );
    assert_eq!(ledger_of(&tick(60)), (0, 506, vec![Some(Held)]));
    assert_eq!(count(root, &format!("{prune} AND kept_from IS NULL")), 0);
    assert_eq!(ledger_of(&tick(HOLD - 60)), (0, 0, vec![Some(Held)]));
    assert_eq!(count(root, prune), 1_506, "nothing goes in the hold");
    let mut deleted = 0;
    for turn in 0..10 {
        let (rows, _, phases) = ledger_of(&tick(HOLD + 7_200 + turn));
        assert!(!phases.is_empty() && phases.iter().all(|phase| *phase == Some(Open)));
        deleted += rows;
    }
    assert_eq!(deleted, 1_505);
    assert_eq!(count(root, prune), 1);
    assert_eq!(count(root, "id = 'acme:held'"), 1, "the held add stays");
    assert_eq!(count(root, "revision IS NOT NULL"), revisions);
    assert_eq!(
        count(root, "id = 'aging:revised'"),
        1,
        "a sweep with a revision stays"
    );
}

/// An archive that carries no ledger keeps the ledger here, so a ledger here that the check at
/// its open refuses refuses the restore before the mark, and the preview names the same refusal
/// from its copy of that ledger. Nothing of the node changes. Break: the preview checks no ledger
/// here, and names no refusal.
#[cfg(debug_assertions)]
#[test]
fn a_kept_ledger_that_does_not_read_refuses_the_preview_and_the_run_alike() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = dir.path().join("backup.tar.gz");
    archive_with_no_ledger(&roots, &archive);
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("CREATE TRIGGER extra AFTER INSERT ON journals BEGIN SELECT 1; END")
        .unwrap();
    let before = super::digests_under(root);
    let words = "this archive carries no ledger, so the restore keeps the one here, and that one \
                 does not read";
    let said = super::restore_era::previewed(&roots, &archive);
    let named = format!("with --yes, this restore is refused: {words}");
    assert!(said.lines().any(|line| line.starts_with(&named)), "{said}");
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.starts_with(words), "{refused}");
    assert!(!state::backup::unfinished(root));
    assert_eq!(super::digests_under(root), before);
}

/// A ledger that the check at its open refuses stops the start, with the words that the row of
/// the troubleshooting names. A restore of an archive that carries a ledger then ends with that
/// ledger in place: the copy of the ledger here takes the branch of damage, whose rows the restore
/// reads by point reads alone, and the ledger here keeps its bytes until the files go in. The next
/// open of the manager, as at a start, goes on. The preview says what the run does: it names no
/// refusal. Breaks: the check names another table in its refusal, so the words of the row do not
/// match; refuse the damage of the copy of the ledger here, in the run or in the preview.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_the_start_refuses_comes_back_by_a_restore() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("CREATE TRIGGER extra AFTER INSERT ON journals BEGIN SELECT 1; END")
        .unwrap();
    let Err(refused) = config::ConfigManager::open(&roots) else {
        panic!("the start took a ledger that the check refuses");
    };
    let refused = refused.to_string();
    assert!(
        refused.starts_with("sqlite_master row of the part control holds"),
        "{refused}"
    );
    let before = std::fs::read(root.join(state::STATE_FILE)).unwrap();
    let said = super::restore_era::previewed(&roots, &archive);
    assert!(!said.contains("with --yes,"), "{said}");
    assert_eq!(std::fs::read(root.join(state::STATE_FILE)).unwrap(), before);
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("after the mark"));
    assert_eq!(std::fs::read(root.join(state::STATE_FILE)).unwrap(), before);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    let manager = config::ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "the restore records the configuration of the archive as a new revision"
    );
}

/// A ledger here that does not read, beside an archive that carries a ledger and was written with a
/// passphrase, restored with none: its accounts stay sealed in the archive, so the accounts here
/// stay and the plan of the times takes no damage of the file here as its own. The restore goes on,
/// because its checks judge no ledger here: the build takes the ledger of the archive. The next
/// open of the manager goes on. Break: judge the part `control` at a restore, and the plan of the
/// times refuses the restore.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_here_that_does_not_read_gives_way_to_an_archive_with_sealed_accounts() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("CREATE TRIGGER extra AFTER INSERT ON journals BEGIN SELECT 1; END")
        .unwrap();
    assert!(
        config::ConfigManager::open(&roots).is_err(),
        "the start took a ledger that the check refuses"
    );
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    let manager = config::ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// An archive whose ledger is of the version before the facts of who gave a command: the restore
/// brings it to this build, and each command of it keeps its row and has no fact. The control: the
/// ledger that the archive replaces had them. Break: refuse such an archive, or fill the facts of an
/// old row with a word.
#[cfg(debug_assertions)]
#[test]
fn an_archive_of_a_ledger_with_no_facts_restores() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let id = config::CommandId::new("aging:old").unwrap();
    let adoption = |control: &state::ControlStore| {
        let mut rows = control.audit(UnixSeconds::new(0), 50).unwrap();
        rows.retain(|row| row.revision == Some(Revision::new(1)));
        let row = rows.pop().expect("the command of the adoption");
        (control.given(&row.id).unwrap().unwrap(), row)
    };
    let (before, row) = adoption(&state::ControlStore::open(root).unwrap());
    assert!(before.how.is_some(), "the control: {before:?}");
    let archive = archive_at(dir.path(), &roots, 26, None, "");
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(version_of(root), 34);
    let control = state::ControlStore::open(root).unwrap();
    // By its id, because the list of the audit does not read the short rows that the archive holds.
    let kept = control
        .get(&row.id)
        .unwrap()
        .expect("the command came back");
    assert_eq!(
        control.given(&row.id).unwrap(),
        Some(state::Given::default())
    );
    assert_eq!((kept.id, kept.origin), (row.id, row.origin));
    assert_eq!(control.given(&id).unwrap(), Some(state::Given::default()));
}

/// An archive whose ledger is of the version before the words of a rollover: the restore builds the table
/// of the overrides again. Each row keeps its values and its place, and a `resume` still clears its end.
/// Breaks: the rows get new places. The restore refuses such an archive.
#[cfg(debug_assertions)]
#[test]
fn an_archive_with_overrides_of_version_32_restores() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let rows = "
        INSERT INTO signing_overrides
            (rowid, audit, command, apex, asked, actor, shown, said, state, result, received_at,
             settled_at, proofs, actor_id, how, credential, client, actor_name)
        VALUES
            (5, zeroblob(16), 'left', x'04686f6d65046172706100', 'leave', 'a-1', 's1', 'w1',
             'applied', 'r1', 90, 91, 3, 'i1', 'session', 'c1', '2001:db8::1', 'n1'),
            (9, x'07070707070707070707070707070707', 'again', x'04686f6d65046172706100', 'resume',
             'a-2', 's2', 'w2', 'applied', 'r2', 80, 81, 4, 'i2', 'token', 'c2', '192.0.2.2', 'n2');
        INSERT INTO signing_cleared (resume, cleared)
            VALUES (x'07070707070707070707070707070707', zeroblob(16));";
    let archive = archive_at(dir.path(), &roots, 32, None, rows);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(version_of(root), 34);
    let control = state::ControlStore::open(root).unwrap();
    let page = control.overrides_page(i64::MAX, 10).unwrap();
    let found = page.iter().map(|row| {
        let by = [&row.given.id, &row.given.name, &row.given.credential];
        let by = by.map(|one| one.as_deref().unwrap());
        (row.place, &*row.command, &*row.asked, row.at.value(), by)
    });
    assert_eq!(
        found.collect::<Vec<_>>(),
        [
            (9, "again", "resume", 80, ["i2", "n2", "c2"]),
            (5, "left", "leave", 90, ["i1", "n1", "c1"]),
        ]
    );
    let left = config::CommandId::new("left").unwrap();
    let left = control.signing_override(&left).unwrap().unwrap();
    assert_eq!((&*left.shown, &*left.said), ("s1", "w1"));
    assert_eq!(left.result.as_deref(), Some("r1"));
    assert_eq!(control.open_ends(&left.apex).unwrap(), None);
}

/// Write an act that began, and a login of `account` as the session `session`.
#[cfg(debug_assertions)]
fn act_and_login(root: &Path, account: &str, session: &str) {
    let control = state::ControlStore::open(root).unwrap();
    let begun = control.begin_act(&state::NewAct {
        action: state::ActAction::CacheFlush,
        object: Some(session),
        detail: None,
        by: &tadoru_core::Acting::server(),
        now: UnixSeconds::new(100),
    });
    assert!(begun.unwrap().is_some());
    let auth = state::AuthStore::open(root).unwrap();
    let row = state::Session {
        id: session.to_string(),
        verifier: String::from("hashed"),
        account: account.to_string(),
        csrf: String::from("forgery"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(i64::MAX),
    };
    assert!(
        auth.start_session(
            &row,
            &auth.account(&row.account).unwrap().unwrap().mark,
            None
        )
        .unwrap()
        .is_done()
    );
}

/// The values that the first revision changed.
#[cfg(debug_assertions)]
fn values_in(root: &Path) -> String {
    let connection = rusqlite::Connection::open(root.join(state::STATE_FILE)).unwrap();
    let sql = "SELECT content FROM command_values JOIN commands ON id = command WHERE revision = 1";
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// The acts and the values of the changes come with the ledger of the archive, and the acts of the sessions with its accounts. Where
/// the accounts stay sealed, those of the node stay, with its sessions. The restore ends the sessions of
/// the archive and writes no row for them, an act that began stays so, and the number of a row that went
/// is not given again. Break: leave a table out of the copy, write a row for each session that the
/// restore ends, or start the numbers again.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_the_acts_with_the_part_that_holds_them() {
    for sealed in [false, true] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        let bob = state::AuthStore::open(root)
            .unwrap()
            .create_account(
                "bob",
                tadoru_core::Role::Operator,
                None,
                Some("held"),
                state::Vouch::Host,
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        act_and_login(root, &bob.id, "in-the-archive");
        act_and_login(root, &bob.id, "gone");
        let gone = rusqlite::Connection::open(root.join(state::STATE_FILE))
            .unwrap()
            .execute_batch(
                "DELETE FROM acts WHERE object = 'gone';
                 DELETE FROM session_acts WHERE detail = 'gone';",
            );
        gone.unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let secret = sealed.then_some(passphrase.as_path());
        backup(&roots, Some(archive.clone()), false, secret, "0.1.0").unwrap();
        act_and_login(root, &bob.id, "after-the-archive");
        let values = values_in(root);
        assert!(values.contains("server.toml"), "the control: {values}");
        rusqlite::Connection::open(root.join(state::STATE_FILE))
            .unwrap()
            .execute_batch("UPDATE command_values SET content = 'after the archive'")
            .unwrap();

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(values_in(root), values, "sealed {sealed}");
        let control = state::ControlStore::open(root).unwrap();
        let acts = control.acts(10).unwrap();
        assert_eq!(acts.len(), 1, "sealed {sealed}: {acts:?}");
        assert_eq!(acts[0].object.as_deref(), Some("in-the-archive"));
        assert_eq!(acts[0].outcome, state::ActOutcome::Started);
        drop(control);

        let auth = state::AuthStore::open(root).unwrap();
        let mut logins: Vec<_> = auth
            .session_acts(10)
            .unwrap()
            .into_iter()
            .map(|act| (act.action, act.detail.unwrap()))
            .collect();
        logins.reverse();
        let mut wanted = vec!["in-the-archive"];
        wanted.extend(sealed.then_some("after-the-archive"));
        let wanted: Vec<_> = wanted
            .into_iter()
            .map(|session| (String::from("login"), session.to_string()))
            .collect();
        assert_eq!(logins, wanted, "sealed {sealed}");
        let stands = auth.session("in-the-archive").unwrap().is_some();
        assert_eq!(stands, sealed, "the sessions of the node stay alone");
        drop(auth);

        act_and_login(root, &bob.id, "the-next");
        let next = state::ControlStore::open(root).unwrap().acts(1).unwrap();
        assert_eq!(next[0].seq, 3, "sealed {sealed}: the number of an act");
        let next = state::AuthStore::open(root)
            .unwrap()
            .session_acts(1)
            .unwrap();
        let wanted = if sealed { 4 } else { 3 };
        assert_eq!(
            next[0].seq, wanted,
            "sealed {sealed}: the number of a login"
        );
    }
}
